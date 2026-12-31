# Browser extension

- Version: 1
- Status: Draft. Nothing implements this page yet.

This page specifies the Seirei Pass extension for Chrome. It covers the parts of the extension, its link to the desktop app, the rules for matching a website with a login, the inline menu, and the performance budgets.

[Issue #29](https://github.com/seirei-app/seirei-pass/issues/29) records what Guilherme decided:

- Seirei Pass gets a Chrome extension.
- It must be very fast. Slowness is one of Guilherme's biggest complaints about the 1Password extension. The limits are therefore numbers that a check enforces.

Everything else on this page is a proposal. [Open questions](#open-questions) lists the choices that only Guilherme can make. [R-011](../empirical-research.md#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep) has the sources and the measurements.

- [Summary](#summary)
- [What this design does not protect](#what-this-design-does-not-protect)
- [Parts](#parts)
- [Manifest](#manifest)
- [Content scripts](#content-scripts)
- [Link to the desktop app](#link-to-the-desktop-app)
- [Which login belongs to a page](#which-login-belongs-to-a-page)
- [Filling a login](#filling-a-login)
- [Passkeys](#passkeys)
- [Performance budgets](#performance-budgets)
- [Measurement](#measurement)
- [Threats and mitigations](#threats-and-mitigations)
- [Scenarios for the implementation](#scenarios-for-the-implementation)
- [Required changes to other specs](#required-changes-to-other-specs)
- [Rejected alternatives](#rejected-alternatives)
- [Open questions](#open-questions)

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all capitals.

`enc` and the types are those of the [vault format](vault-format.md#encoding).

| Term | Meaning |
| --- | --- |
| App | The desktop app on an enrolled device |
| Worker | The extension's service worker |
| Detector | The small script that Chrome puts into the top document of every `https` page |
| Fill script | The larger script that the worker adds to one document when a person needs it |
| Menu | The list of logins under a field. It is a page of the extension in a frame. |
| Host | The native messaging host, a small program that Chrome starts and that forwards messages to the app |
| Origin | Scheme, host, and port, as Chrome reports them |
| Site | The registrable domain of a host, from the [Public Suffix List](https://publicsuffix.org/) |

## Summary

1. A person connects the extension to the app once, compares a code, and enters the master password in the app.
2. The detector waits in the top document of each `https` page. It listens for the focus and looks once, while the browser is idle, for a login field. Frames get nothing.
3. If it finds one, it tells the worker. The worker connects to the app through the host, before the person needs it.
4. The person clicks the field or enters it with the Tab key. The worker asks the app for matches and gives the app the origin that Chrome reported.
5. The app compares the origin with the saved websites, and returns titles and usernames. The menu shows them.
6. The person chooses one. The app checks the origin again and returns that login only. The fill script writes it into the fields.

```mermaid
flowchart LR
    subgraph page["Web page: untrusted"]
        field["Login field"]
        det["Detector and fill script"]
    end
    subgraph ext["Extension: holds no vault"]
        worker["Worker"]
        menu["Menu and popup"]
    end
    host["Host"]
    subgraph app["Desktop app"]
        match["Origin matcher"]
        vault[("Vault and keys")]
    end
    field --> det
    det -->|"the person opened a login field"| worker
    worker -->|"origin from Chrome, encrypted"| host
    host --> match
    match --- vault
    match -->|"titles and usernames"| host
    host --> worker
    worker --> menu
    menu -->|"the person's choice"| worker
    worker -->|"one login, one document"| det
```

Three choices carry the design:

- **The app decides.** It holds the keys, the websites, and the Public Suffix List. The extension asks one question at a time.
- **Work follows the focus.** The extension does not watch the page for changes and does not scan it again. A page without a login field costs three listeners and one query, and its frames cost nothing.
- **The slow steps happen early.** The worker and the host start when a login field appears, not when the person focuses it.

## What this design does not protect

- **The page gets what the person fills in.** A script on that page can read it at once.
- **A compromised extension can ask for logins.** It can claim any origin. The app limits [how many and how fast](#limits-against-a-compromised-extension), and cannot tell a false origin from a real one. Below the limits, such an extension also learns titles and usernames.
- **Malware with the user's privileges** is [out of scope](../threat-model.md#malware-with-the-users-privileges), as for the app.
- **A page can find out that the extension is installed**, for example when the menu opens. The menu opens only if something matches, or if the app is locked or closed. The page therefore also learns whether the person has a login for its site. It learns no title, no username, and not how many logins match.
- **JavaScript cannot erase a string.** A login stays in the memory of the browser until Chrome reuses it. The documentation MUST NOT claim otherwise.

## Parts

| Part | Where it runs | What it does | What it never has |
| --- | --- | --- | --- |
| Detector | Isolated world of the top document | Notices a login field and tells the worker | Any data from the vault |
| Fill script | Isolated world of one document, on demand | Places the menu, and writes one login into the fields | A list of titles or usernames |
| Worker | Extension process | Talks to the app, and reads the origin from Chrome | A key of the vault, or anything from the vault on disk |
| Menu | Frame of the extension's origin, inside the page | Shows matches and takes the choice | A password or a one-time code before the choice |
| Popup | Extension page | Shows the state and the matches for the current tab | A list of the whole vault |
| Host | Native process, one for each connected browser profile | Forwards messages between Chrome and the app | Any key, or the content of a message |
| App | Desktop app | Matches origins, releases logins, and holds everything | |

The extension MUST NOT store a login, a title, a username, or the address of a visited page in `chrome.storage`, IndexedDB, a cookie, a cache, or a log. It stores only its [pairing](#pairing) and the times of its last attempts to connect. A page of the extension MUST NOT ask for the master password. The person always unlocks in the app.

## Manifest

| Key | Value | Reason |
| --- | --- | --- |
| `manifest_version` | 3 | |
| `minimum_chrome_version` | 137 | The first version with [Ed25519 in WebCrypto](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/sign), which [pairing](#pairing) needs |
| `permissions` | `nativeMessaging`, `scripting` | Reach the host. Add the fill script to one document. |
| `host_permissions` | `https://*/*` | Without it, the detector cannot run where a login form is. [EX-14](#open-questions) asks about a narrower default. |
| `content_scripts` | The detector only, with `run_at: document_idle`, and not in frames | See [content scripts](#content-scripts) |
| `web_accessible_resources` | The menu page only, with `use_dynamic_url: true` | A page cannot guess the address |
| `externally_connectable` | `{"ids": []}` | Without this key, [every other extension can connect](https://developer.chrome.com/docs/extensions/reference/manifest/externally-connectable). |
| `content_security_policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'` for extension pages | No network, no inline code, and no WebAssembly |
| `commands` | One shortcut, see [EX-13](#open-questions) | |

- The extension MUST NOT ask for another permission without a change to this table. The [budget check](#what-the-check-does) compares the manifest with a fixed list, so a new permission fails until someone reviews it.
- In particular, it does not use `tabs`, `webRequest`, `webNavigation`, `cookies`, `history`, `clipboardRead`, `clipboardWrite`, `storage`, or `management`. The [three products that we measured](../empirical-research.md#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep) ask for 8 to 16 permissions at installation.
- The extension MUST NOT make a network request. Website icons, telemetry, and update checks are not part of it.
- It has no runtime dependency from npm. All code is in the package, and none is loaded later.

## Content scripts

### Detector

The detector is one file without a framework. It does exactly this:

1. It adds three passive listeners in the capture phase: `focusin`, `click`, and `keyup`.
2. It checks whether the element that already has the focus is a login field. If so, it reports `warm`.
3. Otherwise, it asks for one idle callback, with a limit of 1 second. There it makes one `querySelector` call for password, username, and one-time code fields. If a field exists, it reports `warm`.

After that, it sends two kinds of report. Each one is a message to the worker, without the page address:

| Report | When | What the worker does |
| --- | --- | --- |
| `warm` | The first login field exists or gets the focus, at most once for each document | Connects to the app. It asks the app nothing. |
| `open` | A trusted `click` on a login field, or a trusted `keyup` of Tab or Down in one, while no menu is open | Adds the [fill script](#fill-script) and asks the app for matches |

The detector itself has to see the `click` and the `keyup`. If the worker is stopped, a script that it adds later comes too late for a short click.

These rules keep the cost low:

- The detector MUST NOT use an observer, such as a `MutationObserver`, a timer, a scroll or resize listener, or a layout query such as `getBoundingClientRect`.
- It MUST NOT add an element, an attribute, or a style to the page.
- It MUST NOT send a message in a document that has no login field.
- It MUST NOT keep an open port, because a port can keep a page out of the back/forward cache.

A field that the page adds later needs no observer. The events reach the listeners when the person gets there. For a field in an open shadow tree, the detector reads the first element of `composedPath()`. Such a field gets no `warm` report before it has the focus, so the first menu there can be a [cold one](#performance-budgets).

A field is a login field if one of these is true:

- Its type is `password`.
- Its `autocomplete` contains `username`, `current-password`, or `one-time-code`.
- Its type is `text`, `email`, or `tel`, and its `name`, `id`, or `autocomplete` contains a word from a fixed list, such as `user`, `email`, `login`, or `otp`.

The detector ignores `new-password` fields until [EX-9](#open-questions) is answered.

### Frames

Login forms also live in frames, but most frames are advertisements. A script in every frame is expensive even if it is tiny: on a page with 20 empty frames, our detector alone added 45 ms of main-thread time when it ran in all of them, and 3 ms when it ran only in the top document.

An inline menu in a frame would also be unsafe. The page around the frame can move the whole frame under the pointer, and the menu inside cannot notice.

The extension therefore puts no script and no menu into frames by itself. A person fills a login in a frame with the [popup](#popup). When the popup opens, the worker calls `chrome.scripting.executeScript` once, with `allFrames`, `injectImmediately`, and a small file from the package. That script sends one report if the active element of its document is a login field, and then ends.

- The worker takes the origin and the `documentId` from the `sender` of that report. It MUST NOT use the result of `executeScript`, because the result has no origin from Chrome.
- The popup shows each frame when its report arrives. It MUST NOT wait for the other frames, because one frame that never finishes loading would block it.

The worker MUST ignore a report whose `sender.origin` is the text `"null"`, which Chrome gives for a sandboxed document. The extension does not work in documents with an opaque origin, `about:blank`, `data:`, or `blob:`.

### Fill script

The worker adds the fill script with `chrome.scripting.executeScript` and the `documentId` of the report. The script then exists in that one document only. It runs after an `open` report or when the person chooses a login in the popup, and never for a `warm` report.

- It finds the fields that belong together: those in the same form, or in the same document if there is no form.
- It places the menu and watches its position while it is open.
- It writes the login into the fields, and sends the `input` and `change` events that the page expects.
- When the menu closes, it removes the menu from the page. When neither the field nor the menu has the focus, it also removes all its listeners. The next `open` report starts it again.

A `MutationObserver` MAY run only while the menu is open, and only on the menu's own element.

## Link to the desktop app

### Host

[Chrome native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) starts a program and exchanges length-prefixed JSON with it over standard input and output. The host is that program. The worker uses `connectNative`, so that one process serves many requests. `sendNativeMessage` would start a new process each time.

- The host's manifest lists exactly one entry in `allowed_origins`: the ID of the published extension. Development builds use another host name and another ID.
- Chrome passes the caller's origin as the first argument. The host MUST stop if it is not the expected one.
- The host connects to the app's socket and forwards messages. A message to the app has at most 64 KiB, and one to the extension at most 512 KiB. Chrome's own limit for the second is 1 MB.
- The host reads only whether a message is a [control message](#control-messages). It MUST NOT decrypt, store, or log a message.
- When standard input closes, the host MUST exit.
- The host MUST NOT start the app by itself. It starts the app only for an `open_app` message, which follows a click, and only from the fixed path where the app is installed.

The app listens on a socket that only its user can open. For each connection, it MUST check that the peer has the same user ID. Where the operating system allows it, the app SHOULD also check the code signature of the host and of the browser that started it, as [1Password does](https://support.1password.com/1password-browser-connection-security/) for browsers on macOS and Windows.

**BLOOD helps here.** The host is written in BLOOD, like the app. A throwaway host in BLOOD 0.0.28 had 354 KB. In a direct test it answered its first request about 4 ms after its start at the median, and the same program in Node needed 39 ms or more. We found these parts and gaps in the source at tag [`v0.0.28`](https://github.com/anomalyco/blood/tree/v0.0.28):

| Need | What exists |
| --- | --- |
| Socket for one user, and the peer's user ID | [`std.sys.Unix`](https://github.com/anomalyco/blood/blob/v0.0.28/std/sys/unix.blood) has `listen_with_mode` and `peer`, on Linux and macOS. On Windows every call fails, so Windows needs another way. |
| Parse a host, and convert an international name | [`std.url`](https://github.com/anomalyco/blood/tree/v0.0.28/std/url) |
| AES-256-GCM and Ed25519 | [`crypto.awslc`](https://github.com/anomalyco/blood/blob/v0.0.28/pkg/crypto/awslc/README.md). X25519 and HKDF are in our own [`crypto/`](../../crypto/README.md). The app reaches all of them through the vault core's [`Crypto`](../../vault/crypto.blood) interface, which needs [three more operations](#vault-core). |
| Public Suffix List | Not found. The app needs its own copy and matcher. |
| Code signature of another process | Not found |

BLOOD also compiles to WebAssembly. The extension does not use it, because all matching and cryptography on vault data happen in the app.

### Pairing

Chrome's `allowed_origins` stops other extensions. It does not tell the app which browser profile asks, and it does not tell the extension that the host is real. Pairing does both.

1. The person opens **Settings > Browser** in the unlocked app and selects **Connect**. The app accepts one attempt in the next 2 minutes. The person then selects **Connect** in the extension. The extension MUST NOT start or repeat an attempt by itself.
2. The extension makes an Ed25519 key pair that cannot be exported, and a 32-byte nonce. It sends `SHA-256(enc("seirei-pass/extension/v1/pair-commit", extension_key, nonce_e))`.
3. The app makes its own key pair for this pairing, and sends `app_key` and a 32-byte `nonce_a`.
4. The extension sends `extension_key` and `nonce_e`. The app checks them against step 2.
5. Both show a 6-digit code: the first 16 bytes of `SHA-256(enc("seirei-pass/extension/v1/pair-code", extension_key, app_key, nonce_e, nonce_a, extension_origin))` as a big-endian integer, modulo 10^6.
6. The person compares the codes and confirms on **both** sides that they match: in the extension with a button, and in the app with the master password ([EX-5](#open-questions)). Each side stores the other's key only after its own confirmation. Otherwise it wipes the attempt.

Whoever stands between the two must choose a key in step 2 or 3 before it knows the other nonce. It therefore has one chance in a million for each attempt that the person starts.

The extension keeps its key pair in IndexedDB as a `CryptoKey` that cannot be exported, and the `app_key`.

The app keeps a **pairing object** in the account: a random `pairing_id`, a name, the extension's public key, the app's signing seed, and the time of the pairing. The account key seals it, like the device keys. [XV-4](#vault-format) lists what the vault format needs for this.

- The app stores a new pairing with one [commit](vault-format.md#commit-protocol), after the person confirmed it and before it tells the extension that the pairing worked. If the commit fails or is not confirmed, the pairing failed. This commit also saves the person's other edits, because the vault core has one commit for all changes.
- An account that is open as read-only cannot get a new pairing. Its stored pairings keep working.
- The app lists every pairing with its name, its day, and its last use since the app started. It MUST NOT write to the disk for a last use, because each write is a full commit.
- The person can remove a pairing without the master password. The commit removes the object, and the app ends the session at once.
- A pairing belongs to one device. It never syncs, and it is not in a backup file.

### Session

A session exists only while the app is unlocked.

1. The extension sends its pairing ID, a new X25519 public key, and a 32-byte nonce.
2. The app answers with its own new X25519 public key, a nonce, and an Ed25519 signature over the label, both keys, both nonces, and the pairing ID.
3. The extension checks the signature with the stored `app_key`, and answers with its own signature over the same bytes and the app's signature.
4. Both derive two AES-256-GCM keys with HKDF-SHA-256, one for each direction. The nonce of each message is a counter that starts at 0.

The first implementation MUST define the exact bytes of the signatures and of the HKDF inputs. The HKDF input covers the hash of all three handshake messages.

Either side MUST end the session if a signature is wrong, a message does not decrypt, or a counter is not the next one. An all-zero X25519 result MUST end it too. The extension MUST NOT send a website, a field, or a login outside a session. The first implementation MUST add test vectors for pairing and sessions, and this protocol is part of the review in question [S4](../project-goals.md#security).

The app wipes the session keys when it locks. A locked app cannot sign, because its pairing key is sealed.

### Control messages

Without a session, only these messages exist besides those for pairing and for the handshake:

| Message | From | Meaning |
| --- | --- | --- |
| `locked`, `unlocked` | App | The state changed. After `unlocked`, the extension starts a session. |
| `closed` | Host | Nobody listens on the app's socket. |
| `open_app` | Extension | Open the app, or bring it to the front. |

Nobody signs them, so they are only hints. They contain no other data. A false host can use them in two ways:

- After a false `unlocked`, it receives the first message of the handshake. That message has a pairing ID, which is random, and no website.
- After a false `locked` or `closed`, it sees the moment when the person clicks to unlock. It could then open a copy of the app's window and ask for the master password. Only a program with the user's privileges can register a false host, so this is the [malware](../threat-model.md#malware-with-the-users-privileges) that no rule here can stop.

### Messages

| Request | The app returns |
| --- | --- |
| `match(origin, top_origin, ancestors, fields)` | Up to 20 matches: a random handle, title, username, saved host, and whether a [confirmation](#confirmations) is needed. Never a password or a code. Titles and usernames are cut after 200 characters. |
| `fill(handle, origin, top_origin, ancestors, fields, confirmed)` | The username, the password, or the current one-time code, and only the ones that `fields` names. The error `confirmation_needed` if `confirmed` is missing. The error `too_large` if a value does not fit into a message. |
| `lock` | Nothing |

- For an origin that is not `https`, the app MUST answer `match` with nothing before it looks into the index.
- `origin` is `sender.origin` from Chrome, and `top_origin` comes from `sender.tab.url`. The worker MUST NOT take either from the content of a message. `ancestors` comes from `location.ancestorOrigins`, because Chrome offers it to the worker only with another permission. Chrome warns that [content scripts are less trustworthy](https://developer.chrome.com/docs/extensions/develop/concepts/messaging#security-considerations) than the worker.
- A handle works for one origin, one session, and 2 minutes. The app MUST run the [matching rules](#which-login-belongs-to-a-page) again for `fill`, and decide again whether a confirmation is needed.
- The app calculates the one-time code. The secret behind it never leaves the app.
- There is no request for all items, for a search, or for an item by its ID.

### Limits against a compromised extension

- The app releases logins of at most 10 different items in a minute and 60 in a day for each pairing. After that, each further one needs a confirmation in the app ([EX-7](#open-questions)).
- The app answers `match` with logins for at most 10 different sites in a minute and 60 in a day for each pairing. After that, it answers with nothing until the person agrees in the app. An extension can still try as many sites as it likes, but it learns titles and usernames only up to this limit.
- A `match` that finds nothing does not count. Otherwise a web page could use up the limit, by sending a window through many login pages, and so switch off filling.
- The app counts in memory, with a clock that never runs backward. A lock does not reset the counts, but it wipes the list of sites behind them, so a site can count twice. A restart of the app resets them. An extension cannot cause one.
- The app shows the last fills with time and host. It keeps this list only in memory, and wipes it on lock.
- A person can mark an item so that every fill needs a confirmation in the app ([EX-6](#open-questions)).
- A fill MUST NOT restart the timer of the auto-lock. Otherwise the extension could keep the app unlocked forever.

### When the app is locked, closed, or missing

| State | What the person sees in the menu and the popup | What the extension does |
| --- | --- | --- |
| Unlocked | The matches | |
| Locked | One row: "Unlock Seirei Pass" | A click brings the app to the front. After the unlock, the menu shows the matches if the same field still has the focus. |
| Closed | One row: "Open Seirei Pass" | A click sends `open_app`. |
| Host missing, or never paired | Nothing in the page. The popup explains the setup. | The worker does not try again for one hour, or until the person opens the popup. |
| The connection breaks | The menu closes. | The worker connects again at the next report, at most 3 times in a minute. |

Chrome can stop the worker at any time, so the extension stores the times of its last attempts next to its pairing. They say nothing about a website.

The extension has no offline mode. Without the app it fills nothing.

### Life of the worker

Chrome stops a worker [after 30 seconds without an event](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle). An open native messaging port [keeps it alive](https://developer.chrome.com/blog/longer-esw-lifetimes).

- The worker opens the port at the first report, when the popup opens, or when the person uses the shortcut.
- It closes the port 2 minutes after the last request ([EX-17](#open-questions)). The host then exits, and Chrome stops the worker.
- The worker MUST work after Chrome stops it at any moment. It MUST register its listeners before its first `await`, and keep nothing in memory that it cannot ask for again.
- It MUST NOT use an alarm or an empty message to stay alive.

## Which login belongs to a page

The app applies these rules, not the extension. It has one matcher, and the [scenarios](#scenarios-for-the-implementation) test it with generated origins.

### Index of websites

The [vault core](../../vault/README.md) keeps saved items encrypted on the disk and opens one at a time. Opening all of them for each `match` would be too slow. In a test, one item took 13 to 17 microseconds, so 5,000 items would need about 70 ms.

- After an unlock, the app reads each active item once and builds an index: website, mode, vault, and item ID. It holds nothing else of an item.
- For a `match`, the app looks into the index and then opens only the items that match, at most 20, for their titles and usernames.
- The app updates the index with each edit. An item that was deleted leaves it at once.
- A saved website is private. The index MUST be in a type that is wiped, and the app MUST wipe it on lock. It MUST NOT be written to the disk.
- Until the index is complete, `match` waits. The app builds it outside the thread that draws the interface.
- An item that the app cannot read is not in the index. The app already [reports](vault-format.md#opening-an-account) it.
- For an item [in conflict](sync-protocol.md#merge-rules), the app uses the displayed version, and the menu says that the login has a conflict.

### Websites

A login has a list of websites. Each one is an origin and a mode:

| Mode | Matches |
| --- | --- |
| Exact host (default) | The same host and port. Other hosts of the same site appear in a second group and need a confirmation. |
| Same site | Every host of the same site, on port 443 |
| Never | Nothing. The app remembers that the person does not want this website. |

### Rules

1. The scheme of the document MUST be `https`, and so must the scheme of every page around it. An opaque origin matches nothing.
2. The app MUST parse the origin itself, and reject one that is not in the form that the [URL standard](https://url.spec.whatwg.org/) gives. It compares hosts as lowercase ASCII, so `xn--` names never look equal to another name.
3. The app compares whole labels. `example.com.evil.test` and `notexample.com` do not match `example.com`.
4. The site is the public suffix and one more label, with both sections of the Public Suffix List. `alice.github.io` and `bob.github.io` are therefore two sites.
5. An IP address, a name with one label, and a host that is itself a public suffix match only as an exact host.
6. The app MUST NOT have a list of hosts that count as equal, such as two domains of one company. The person adds a second website to the login instead.
7. A saved `http` website matches the same host on `https`. Nothing ever matches on `http` ([EX-3](#open-questions)).
8. The app never offers "looks similar" results. If nothing matches, the menu does not open.

The Public Suffix List ships with the app and changes only with an app update. The app MUST NOT download it, because it makes no network request except for sync. An old list can treat two customers of a new hosting service as one site. That only affects the second group and "Same site" logins.

### Logins in frames

The app matches the origin of the **frame**, never the one of the page around it. Every fill into a frame needs a [confirmation](#confirmations) in the popup, also if both origins are the same ([EX-4](#open-questions)). The app rejects it if an ancestor is not `https`.

A page that controls its own process can lie about `ancestors`, but not about its own origin or the one of the tab.

### Confirmations

A confirmation replaces the content of the menu or the popup. It names every host in full: the one that the login is saved for, the one that gets it, and for a frame also the one of the tab. For example: "This login is saved for `accounts.example.com`. Fill it on `forum.example.com`, inside the page `shop.test`?" The person must select **Fill** there. In the menu, the rules for [clicks](#clicks) apply again from the start. The app also marks the fill as confirmed in its list.

## Filling a login

Nothing is ever filled when a page loads. Every fill follows a choice in the menu or the popup, or the shortcut.

### Menu

The menu exists only in the top document. The fill script adds one element to it. It has a closed shadow tree with the menu's frame, and it opens in the top layer with the popover API. The frame is a page of the extension, so a script of the web page cannot read it or click in it. The menu receives the matches directly from the worker.

The worker makes a random token for each menu and gives it to the fill script, which puts it into the fragment of the frame's address. The menu sends it to the worker once. The worker accepts it once, only from a menu page in the same tab, and connects this frame with the `documentId` that asked. A menu page without a valid token stays empty. The menu MUST ignore window messages, and MUST NOT send any to the page.

- The menu opens under the field after an `open` report, which always follows an action by the person on that field. If a page sets the focus by itself, nothing opens, and the app gets no question. The first click or Down key in the field then opens the menu ([EX-12](#open-questions)).
- A page can still arrange such a click, for example with a label. An open menu is therefore no proof that the person wanted it. Only the rules for [clicks](#clicks) protect the login.
- The menu has a fixed size that does not depend on the number of matches, and scrolls. The page can read the size of its element.
- If the field is in a modal dialog, the element MUST be inside that dialog. Chrome does not deliver clicks to anything outside it.
- It shows the title, the username, and the saved host. It shows matches for the exact host first.
- While the menu is open, the Down key moves the focus from the field into the menu. The arrow keys, Enter, and Escape then work there. The fill script never passes a key to the menu, because a page that controls its own process could invent one.
- It closes when neither the field nor the menu has the focus, the page scrolls the field away, the document changes, or the app locks.
- It has no animation, no website icon, and no web font.

### Clicks

A page can cover, hide, or move an element that an extension adds. [Research from 2025](https://marektoth.com/blog/dom-based-extension-clickjacking/) used this against 11 password managers. The menu therefore accepts a choice, by pointer or by keyboard, only if all of these are true:

1. The event is trusted, and it arrived in the menu's own frame.
2. An `IntersectionObserver` in the menu's frame with [`trackVisibility`](https://web.dev/articles/intersectionobserver-v2) has reported `isVisible: true` **and** an `intersectionRatio` of 1 for the last 300 ms without a break.
3. The fill script has seen the menu's element at the place where it put it, under the same field, in every animation frame of the last 300 ms.
4. The field is still in the document, and the focus is in the field or in the menu.

Otherwise the menu ignores the event and stays open. If condition 2 or 3 fails after the menu has opened, the menu closes.

Condition 3 comes from the page's process. A page that controls that process can lie about it and move the menu under the pointer. It then gets a login of its own origin with a click that the person meant for something else. Conditions 1 and 2 do not depend on that process.

We tested the browser's part in Chrome for Testing 153. A page's overlay turned `isVisible` to false, even a transparent one, and so did opacity and scaling of the menu's element. A `clip-path` on the element did not. It only lowered the ratio, so the ratio is a separate condition. Moving the element caused no report at all, which is why condition 3 exists. A page that fades its `html` or `body` element does not fade the menu, because the menu is in the top layer.

### Writing the values

- The fill script writes only into fields of its own document that the person could see: rendered, not transparent, and at least 10 by 10 pixels. It MUST NOT write into any other field.
- It writes only what the app returned for this document. The worker sends the answer to the `documentId` that asked, so a page that navigates in between gets nothing.
- It never submits the form.

### Shortcut

The shortcut fills at once if exactly one login matches the exact host in the top document and no confirmation is needed. Otherwise it opens the menu, or the popup if the focus is in a frame. The [rate limits](#limits-against-a-compromised-extension) apply. A web page cannot trigger it, because Chrome handles the keys.

### One-time codes

When the focused field is for a one-time code, the menu shows the logins that have one, with the current code hidden. A choice fills the code. The extension does not fill a code together with the password, and does not copy it to the clipboard ([EX-8](#open-questions)).

If the code has less than 3 seconds left, the app returns the next one after the change.

### Popup

The popup shows the state of the app, the matches for the current tab, and buttons to lock and to open the app. If a frame has a login field, the popup lists its host separately, and a fill there needs a [confirmation](#confirmations). A web page cannot cover or move the popup. It has no search over the vault ([EX-10](#open-questions)). It is one static page without a framework.

## Passkeys

Version 1 does not handle passkeys. [EX-11](#open-questions) asks when that should change.

An extension can only offer passkeys if it replaces `navigator.credentials` in the page's own world, or uses Chrome's `webAuthenticationProxy` permission. The first way needs a script at `document_start` on every page: the ones in 1Password and Proton Pass have 25.1 KB and 8.9 KB after gzip compression. It would need its own budget. The vault format also has no field for a passkey yet.

## Performance budgets

A change that breaks a limit MUST NOT merge. To raise a limit, change this table in a pull request of its own, with a [research log](../empirical-research.md) entry and Guilherme's approval.

This table is the only copy of the limits. `scripts/checks/extension-budget` reads it.

| ID | What | Statistic | Limit |
| --- | --- | --- | --- |
| EB-1 | Detector, compressed | Exact | 2,048 B |
| EB-2 | Fill script, compressed | Exact | 12,288 B |
| EB-3 | Menu page with its script and style, compressed | Exact | 10,240 B |
| EB-4 | Worker, compressed | Exact | 30,720 B |
| EB-5 | Main-thread time added to one load of P1, which has no login field | Median difference | 3 ms |
| EB-6 | Main-thread time added to one load of P2, before the focus | Median difference | 5 ms |
| EB-7 | Main-thread time added to one load of P3, all 21 documents together | Median difference | 10 ms |
| EB-8 | Main-thread time added to one load of P4, while the page changes | Median difference | 3 ms |
| EB-9 | Longest task on P1 to P5 that runs a script of the extension | p95 | 5 ms |
| EB-10 | Focus to suggestion, warm | Median | 50 ms |
| EB-11 | Focus to suggestion, warm | p95 | 100 ms |
| EB-12 | Focus to suggestion, cold: worker and host are stopped | p95 | 250 ms |
| EB-13 | Memory added to a tab with P1 | Median difference | 400 KiB |
| EB-14 | Memory added to a tab with P2 while the menu is open | Median difference | 1,024 KiB |
| EB-15 | Stopped worker to its first reply | p95 | 150 ms |
| EB-16 | Native messaging round trip, without matching | Median | 2 ms |
| EB-17 | Native messaging round trip, without matching | p95 | 10 ms |
| EB-18 | Messages from a page without a login field that nobody touches | Exact | 0 count |
| EB-19 | Observers, timers, ports, and extra listeners or idle callbacks of the detector | Exact | 0 count |
| EB-20 | Documents without a login field that get the fill script | Exact | 0 count |
| EB-21 | Frames that get a script before the person opens the popup | Exact | 0 count |
| EB-22 | Tasks of the extension that start later than 2 seconds after the load, while nobody touches the page | Exact | 0 count |
| EB-23 | One `match` in the app, with 5,000 logins | p95 | 5 ms |

**No budget has been measured against the real extension, because it does not exist.** The reasons below come from throwaway programs and from public packages. [R-011](../empirical-research.md#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep) has the method, the numbers, and their limits.

**Size (EB-1 to EB-4).** The throwaway detector has 547 bytes, so 2 KB leaves room for better rules and none for a library. The scripts that 1Password and Proton Pass load in every frame of a page without inputs have 156 KB and 191 KB: the loader or first script, and the large script that it brings. The limits for the other parts are choices and not measurements. They rule out a framework, which is their purpose.

**Page load (EB-5 to EB-9).** Added main-thread time in our tests, with 1Password and Proton Pass without an account:

| Page | Our throwaway detector | 1Password | Proton Pass |
| --- | --- | --- | --- |
| Login form, like P2 | 3.5 ms | 34 ms | 57 ms |
| 20 empty frames, like P3 | 3 ms, or 45 ms if it runs in every frame | 556 ms | 492 ms |
| Page that changes, like P4 | None that we could measure | 36 ms | 74 ms |

Our values are inside the noise of that computer, so they show only that the limits are possible. We have no measurement of P1 and P5. A frame at 60 Hz lasts 16.7 ms, so a task of 5 ms leaves the page most of it. EB-8 is the same as EB-5 on purpose. A page that changes all the time MUST NOT cost more than one that stands still.

**Focus to suggestion (EB-10 to EB-12).** Up to about 100 ms, [people feel that a result is immediate](https://web.dev/articles/rail). The throwaway chain, with the BLOOD host, the menu frame, and 5 matches, needed 15 to 26 ms at the median and 28 to 55 ms at p95. The rest is for the handshake, the encryption, and the matcher in the app. The app has 5 ms for a `match` with 5,000 logins (EB-23). With the [index](#index-of-websites), it opens at most 20 items, which takes about 0.3 ms with the vault core. The search in the index does not exist yet, so nobody has measured the whole step. A cold start adds the start of the worker, the host, and often a process of Chrome. The slowest p95 for this was 124 ms, and with the slowest menu that makes about 180 ms.

**Memory (EB-13 and EB-14).** An isolated world costs memory even if its script is tiny. The throwaway detector added about 280 KB to the page's heap, and 1Password added about 1,700 KB without an account. A limit below 300 KB could not be kept.

**Worker and native messaging (EB-15 to EB-17).** The full round trip through the content script, the worker, the host, and a stand-in app took 0.2 to 0.7 ms at the median and 0.4 to 4.1 ms at p95. Native messaging is therefore not slow by itself. Starting is: a stopped worker needed 36 to 69 ms for its first reply at the median and 40 to 124 ms at p95, depending on the load of the computer. That is the reason for the `warm` report, and for keeping the port open.

**Counts (EB-18 to EB-22).** These find the usual causes of a slow extension without a clock. They give the same result on every computer.

No vendor publishes such limits, and we found no independent numbers for the focus or the round trip of other products. The comparison above covers only size, memory, and page load.

## Measurement

### Setup

The check runs on the contributor's computer, like every [merge check](../design-principles.md#where-merge-checks-run).

- **Browser.** One exact version of [Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/), with its SHA-256 in the script. The script downloads it into the cache of `scripts/check`. It never uses the contributor's own Chrome or profile. An update of this version is a pull request of its own, with the results before and after.
- **Mode.** Headless (`--headless=new`), 1280 by 800 pixels, a new profile for each browser, and no connection to the internet. All test names point to the local server.
- **Extension.** The release build, from the commit under test.
- **Host.** The release build of the real host. A stand-in app answers with 5 matches until the real app can run in a test. After that, the check uses the real app with a generated vault of 5,000 logins.
- **Control.** The script speaks the Chrome DevTools Protocol directly. DevTools MUST NOT be attached to the worker, because that keeps it alive and changes the numbers.

### Pages

The pages are part of the repository, in `extension/budget/pages/`. They are written for this purpose. They contain no copy of a real website and no personal data. A local server delivers them over `https` with a certificate that it makes at the start.

| ID | Page | Why |
| --- | --- | --- |
| P1 | An article with 50 paragraphs and no form | Most pages have no login field |
| P2 | A login form with 30 paragraphs | The normal case |
| P3 | An article with 20 frames from 20 other origins, without fields | Advertisements |
| P4 | A page that adds 10 blocks of 150 rows, each with an input, 50 ms apart | Web apps that change all the time. This is where [scanning extensions](https://github.com/bitwarden/clients/issues/8699) become slow. |
| P5 | A form with 500 inputs and no login field | Large administration pages |
| P6 | A login form that a script adds 2 seconds after the load | Single-page apps |
| P7 | A login form in an open shadow tree | Component libraries |
| P8 | A login form in a frame from another origin | Embedded login |

A change to a page changes the numbers, so it needs the results before and after as well.

### Runs and statistics

1. The check starts three browsers: **A** without the extension, **B** with it, and **C** without it again.
2. One round loads P1 to P5 once in A, B, and C, in an order that changes with each round. The first round does not count. P6 to P8 belong to the counts and the focus tests.
3. The check does 12 rounds. A value is the sum from the start of the navigation until 2 seconds after the load event. In addition, the check loads each page once and watches it for 10 seconds, for EB-22.
4. **Main-thread time** is the CPU time (`tdur`) of the outermost tasks on the main thread of every process that draws a part of the page, from a trace. CPU time changes less than elapsed time when other programs run.
5. **A task of the extension** is an outermost task that contains an event with the address of an extension script. EB-9 uses the CPU time of the longest one of each load.
6. **A difference** is the median over all rounds of B minus A in the same round. The check calculates a 95% confidence interval with 10,000 bootstrap samples and a fixed seed.
7. **Focus to suggestion** starts at the time stamp of the `keyup` of the Tab key that moved the focus into the field, and ends after the first frame in which the menu shows all 5 matches. 100 warm runs and 40 cold runs.
8. For a **cold** run, the check stops the worker, and waits until the extension's process and the host are gone. Without this wait, the process sometimes survives and the result looks faster than it is.
9. **Round trip** starts when the worker sends an encrypted `match` for an `http` origin, and ends when it has decrypted the empty answer. The app answers such a request without the index. 1,000 requests. EB-23 is measured inside the app: 1,000 `match` requests for different sites, in a vault of 5,000 generated logins, after the index is complete. **Wake** starts when a content script sends a message to a stopped worker, and ends with the reply. 40 runs.
10. **Memory** is the used JavaScript heap of the page's main frame after a forced garbage collection, B minus A. The check also prints the memory of the extension's process and of the host, without a limit.
11. **Size** is `gzip -9` of each file in the release package.

### Noise

A busy computer makes these numbers worse. During our own measurements, one round of a page took 2 seconds at one time and more than 10 seconds at another, only because of other work on the same computer.

- **A against C.** Both are the same, so their difference is pure noise. If the median of C minus A is larger than half of a limit in either direction, the computer is **too noisy** for this limit.
- **Pass** only if the upper end of the interval of B minus A is at or below the limit. **Fail** if the lower end is above it. For everything between, and for a page that is too noisy, the check does 12 more rounds of this page, at most twice.
- If the result is still open, the check fails with `INCONCLUSIVE`, and names the load of the computer. It MUST NOT pass, and it MUST NOT skip the limit. The person runs it again on a quiet computer.
- We simulated the pass and fail rules, without the comparison of A and C, with normal noise of 1 to 2.5 ms for each load and a limit of 3 ms. An extension that adds nothing passed in 99% of the runs or more. One that adds 3.5 ms passed in at most 5%. P3 has more noise, because it uses many processes. With the ranges from our measurements, 19% of the runs ended as `INCONCLUSIVE` there. The first implementation MUST measure the noise of each real page without the extension, and set the number of rounds for each page.
- For p95 limits, the check repeats the whole set up to 3 times and needs 2 sets that pass. With 40 cold runs this is coarse: in a simulation, a version with 8% of its runs over the limit still passed in 31% of the cases.
- The check never scales a limit to the speed of the computer. [EX-16](#open-questions) asks which computer counts.

### What the check does

`scripts/checks/extension-budget` runs in this order, and stops at the first group that fails:

1. **Exact limits**, which no noise can change: sizes, the manifest's permission list, and the counts of messages, observers, and injected scripts. The check compares the whole manifest with a fixed copy, so a change such as `all_frames` fails too. The test build adds one more script to the extension. It runs before the detector, in the same isolated world. It counts every observer (`MutationObserver`, `IntersectionObserver`, `ResizeObserver`, `PerformanceObserver`), timer, animation frame, idle callback, port, message, and `addEventListener` call. Three listeners and one idle callback are right, and everything above that counts for EB-19. Counting in the page's own world would always give zero, because [the two worlds do not share variables](https://developer.chrome.com/docs/extensions/develop/concepts/content-scripts). The worker counts the scripts that it adds. It MUST add them as `files` and never as `func`, because a trace shows no address for a function, and EB-9 and EB-22 would miss it.
2. **Proof that the work happened.** Each run must have main-thread tasks, a report from the detector where the page has a login field, 5 painted matches, and one answer for each request. A run without them is an error and never a fast result.
3. **Timed limits**, with the rules above.
4. A table with the limit, the result, the interval, the number of rounds, the browser version, and the computer.

With `--self-test`, the check builds broken versions and MUST fail for each one: a detector that is 3 KB larger, one that blocks for 10 ms, one with a page-wide `MutationObserver`, one that scans the page 3 seconds after the load, an app that answers after 300 ms, and an extension that reports nothing.

The exact limits take seconds. The page loads take about 13 rounds x 5 pages x 3 browsers x 2.3 seconds, which is 7 to 8 minutes on a quiet computer. The whole check SHOULD take less than 12 minutes. `scripts/check` MAY skip the timed limits only if no file that the extension or the host is built from has changed since a commit that passed, and it MUST print that commit.

### Until the extension exists

`scripts/checks/extension-budget` is a placeholder today. It prints `NOT MEASURED` and the list of the limits, and checks only that this table has every row. It fails as soon as the repository contains a folder with `extension` in its name, or a file that uses a typical word of extension code, such as `manifest_version` or `chrome.runtime`. Only Markdown files in `docs/` may contain them. This finds the usual ways to write an extension and not every possible one. The first pull request with extension code must bring the real check with it.

## Threats and mitigations

The [threat model](../threat-model.md#browser-extension) has the threats T46 to T54, with their residual risks.

| Threat | Rules on this page |
| --- | --- |
| Malicious page (T46, T48, T49) | [Rules](#rules) for origins, [frames](#logins-in-frames), [confirmations](#confirmations), and no fill without a choice |
| Clickjacking of the menu (T47) | [Clicks](#clicks) |
| Compromised update of the extension (T50) | [Limits](#limits-against-a-compromised-extension), no [vault data on disk](#parts), the fixed [permission list](#manifest), and the release rules below |
| False native messaging host (T51) | [Pairing](#pairing) and [session](#session) |
| Another client of the app (T52) | [Host](#host) and [pairing](#pairing) |
| Page that controls its own process (T53) | Origins only from Chrome, and lists only to the [menu](#menu) |

Rules for a release:

- The extension is built from a tagged commit, and two builds of the same commit MUST give the same files. Anyone can then compare the published package with the source.
- The store account MUST use [verified uploads](https://developer.chrome.com/docs/webstore/update), so that a stolen account alone cannot publish. The signing key is never on a computer that runs npm packages, and never in this repository. [EX-18](#open-questions) asks who holds it.
- The app MAY refuse extension versions that are known to be bad. It learns of them only through an app update.

## Scenarios for the implementation

The first implementation MUST turn these into tests. Each test MUST be seen to fail against a broken build.

| ID | Scenario | Expected result |
| --- | --- | --- |
| BX-01 | Generated origins with changed schemes, ports, labels, international names, IP addresses, and public suffixes | The matcher gives the same result as a second, independent implementation, and never matches two different sites. |
| BX-02 | A content script claims another origin in its message | The app gets the origin from Chrome. |
| BX-03 | A page navigates between the choice and the answer | Nothing is filled. |
| BX-04 | A page covers the menu, also with a transparent element, or fades, scales, clips, or moves it, before and after it opens | No choice is accepted. |
| BX-05 | A page sets the focus on a login field by itself, also after a click somewhere else, or sends a window through 31 login pages | The menu does not open, and the app gets no `match`. |
| BX-06 | A login form in a cross-origin frame, in a frame inside such a frame, and in a sandboxed frame | No menu in any of them. The popup asks for a confirmation with all hosts for the first two, and offers nothing for the third. |
| BX-07 | A page on `http`, and an `http` page with an `https` login frame | Nothing on either |
| BX-08 | The app locks while the menu is open, and between the choice and the answer | The menu closes. Nothing is filled. |
| BX-09 | A false host answers `match` and `unlocked`, and records everything | It learns no website, and the extension shows and fills nothing. |
| BX-10 | A second extension, a second host process, and a program of another user connect | Each is refused. |
| BX-11 | A message is repeated, dropped, reordered, or changed by one byte | The session ends. |
| BX-12 | A paired client asks for 11 different logins in one minute | The eleventh needs a confirmation in the app. |
| BX-13 | Planted titles, usernames, passwords, codes, and page addresses, and then a search through the browser profile | Nothing is found. |
| BX-14 | Chrome stops the worker at each step | The next action works, and no message is answered twice. |
| BX-15 | The host stops, or the app closes, at each step | The menu closes, and the extension connects again at the next report. |
| BX-16 | A host in the middle replaces a key during pairing, and the person answers "no" on one side only | The codes differ. The side with "no" stores nothing, and the other side cannot start a session. |
| BX-17 | A page with hidden password fields next to a visible form | Only the visible fields get a value. |
| BX-18 | The extension fills logins for an hour without other activity | The app still locks on time. |
| BX-19 | A login field in a modal dialog | The menu opens and accepts a click. |
| BX-20 | A paired client asks for matches on 11 sites with a login in one minute, and on 100 sites without one | The eleventh answer is empty until the person agrees in the app. The 100 others change nothing. |
| BX-21 | A login has a password of 131,072 bytes, the largest value of the vault format | The login is filled, or the person sees an error. Nothing is cut. |
| BX-22 | The power fails at each step while the app stores or removes a pairing | After the restart, the pairing exists completely or not at all. If the extension heard that it worked, it exists. |
| BX-23 | The person changes the master password, and then restores a copy of the account on another computer | The pairing works after the first step. The copy has no pairing after the second. |
| BX-24 | The person edits, adds, and deletes websites, and locks and unlocks the app | The index gives the same matches as a search through all items. After a lock, planted websites are not in the index. |
| BX-25 | The worker is stopped, and the person clicks the field, its label, or presses Tab for a very short time | The menu opens each time. |
| BX-26 | A page has a login frame, a sandboxed login frame, and a frame that never finishes loading, and the person opens the popup | The popup offers only the first frame, without waiting for the third. |

## Required changes to other specs

This page changes no other specification. The changes below are needed before anyone implements it. Whoever makes them MUST take the numbers that are free at that time.

### Vault format

- **XV-1. Websites.** Add a field kind for a website. Its `value` holds exactly `origin: str`, at most 300 bytes, and `mode: u8`, 1 for exact host, 2 for same site, and 3 for never. The [decoder rules](vault-format.md#decoder-rules) apply to it. Today the format has only two kinds, 1 for shown and 2 for hidden text, and both hold plain UTF-8.
- **XV-2. Login fields.** Add field kinds for the username, the password, and the secret of a one-time code with its algorithm, digits, and period. The app MUST NOT guess them from the label of a text field. An item that has only the kinds 1 and 2 therefore never matches a page. These kinds work in an item of type 1, so the extension needs no new `item_type`. This is a part of question P5.
- **XV-3. Confirmation.** Add a field kind for "ask in the app before each fill", with one `u8` as its value, if [EX-6](#open-questions) is accepted.

  An app that does not know a kind treats the whole item as [read-only](vault-format.md#item-type-numbers). Every device needs XV-1 to XV-3 before the first login uses them.
- **XV-4. Pairing object.** Add an object type and a sealed box purpose, with the account key as the key.
  - Like the [device key](vault-format.md#type-4-device-key), the object names the account, itself, and the `account_key_id` in front of the sealed box, and these bytes are the associated data. The plaintext is `name: str`, `extension_key: bytes[32]`, `signing_seed: bytes[32]`, and `created_at: time`.
  - The [manifest](vault-format.md#type-6-manifest) needs a new list, `pairings`, with `pairing_id: id` and `hash: bytes[32]`, sorted by `pairing_id`. Without an entry, the [commit protocol](vault-format.md#commit-protocol) deletes the object as unreachable. The manifest has a fixed list of fields, so this changes the bytes of every manifest, its smallest size, and its test vectors. The format permits this until version 1 is final. VA-6 of [agent access](agent-access.md#required-changes-to-other-specs) also adds lists, so one change should define the order of all of them.
  - Each [key change](vault-format.md#key-changes) that writes a new account key must seal every pairing again. An app that restores a copy of the account on another computer makes new device keys, and it must delete the pairings then.
  - A limit of 16 pairings for each account.
- **XV-5. Labels.** Reserve `seirei-pass/extension/v1/` for the labels on this page. The format says today that its labels start with `seirei-pass/v1/`.
- **XV-6. Key hierarchy.** Add two rows to the [key table](vault-format.md#key-hierarchy): the signing seed of a pairing, 32 bytes, `random(32)`, sealed with the account key, and the two keys of a session, 32 bytes each, derived and never stored. State that a pairing seed never leaves the device, and that no key of the vault goes to the extension. The rule that a key serves only the purposes in that document then covers both.
- **XV-7. Test vectors.** Add the groups `extension-pairing` and `extension-session` to the [plan](test-vectors/README.md#plan).

### Vault core

The code in [`vault/`](../../vault/README.md) follows the format, so the changes above also change it. It needs these parts in addition:

- **XC-1.** The [`Crypto`](../../vault/crypto.blood) interface has public keys and AES-256-GCM, but no Ed25519 signature, no Ed25519 check, and no X25519 agreement. Add all three. The providers have them.
- **XC-2.** `Account` needs functions to add, list, use, and remove a pairing. The signing seed SHOULD stay inside: the app passes the bytes to sign and gets the signature.
- **XC-3.** The [index](#index-of-websites) needs no new function. `items` and `with_item` are enough.

### Sync protocol

- **XS-1.** No change to messages or the server. State that pairings never sync, and that a restored or newly enrolled device has none.

### Agent access and command-line client

- **XA-1.** State in [agent access](agent-access.md) that the extension is not an agent. It has no token, no scope, and no bundle, and its fills are not use records.
- **XA-2.** State in the [command-line client](cli.md) that `seirei` does not use the app's socket. The answer to AG-3 stays as it is, although the app now listens on one.
- **XA-3.** An agent that runs as the same user can reach the socket. The app MUST refuse it for lack of a pairing. Add this to the section about agents that run as the same user.

### Project goals

- **XG-1.** Record the extension as decided, and answer P4 with a link to this page. If [EX-1](#open-questions) is accepted, record TypeScript for the extension as the second approved exception to BLOOD. The goals say today that the server is the only one.

## Rejected alternatives

[R-011](../empirical-research.md#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep) has the sources.

- **Keep a copy of the vault in the extension.** 1Password [shares account information and encryption keys](https://support.1password.com/1password-browser-connection-security/) with its extension. The extension then works without the app. It also needs its own cryptography, storage, and matching, and a compromised update gets everything.
- **Scan the page and watch it with a `MutationObserver`.** This finds fields before the focus. It also makes the cost depend on how often a page changes. Bitwarden had to fix this [more than once](https://github.com/bitwarden/clients/pull/10816).
- **One script with everything on every page.** The fill script and the menu are needed on few pages.
- **The detector in every frame.** This was our first design. It costs about 2 ms for each frame of every page.
- **The menu in a frame after the focus enters it.** The top document can notice this without a script in the frame, and we tested that it works. But the page around the frame can move it under the pointer, so a click there proves little.
- **Draw the menu as elements of the page.** A page can then change it, and the extension cannot see whether it is covered.
- **A window of the app instead of a menu in the page.** It would be the safest choice against clickjacking. It cannot follow a field in the page, and it would need the position of the browser's window. It remains the fallback if the visibility check of Chrome turns out to be unreliable.
- **A local web server in the app.** Any page can send requests to it, and the app would have to prove who asks. Native messaging has a caller that Chrome checks.
- **Rules for permitted origins in the extension.** The extension would need the Public Suffix List, 96 KB after compression, and a compromised update could change the rules.
- **No encryption between extension and app.** The operating system already protects both pipes from other users. But a false host in the user's own profile could then read which sites a person visits, and offer false logins. The cost is one handshake for each connection.

## Open questions

Only Guilherme can close these. Each row says what this page does until then.

| ID | Question | Recommendation and tradeoff |
| --- | --- | --- |
| EX-1 | May the extension and its test program be written in TypeScript? | Yes, without runtime packages, as a second exception to BLOOD. Chrome runs only JavaScript and WebAssembly, and a content script needs JavaScript in any case. The host, the matcher, and the cryptography for vault data stay in BLOOD. |
| EX-2 | Does a new login match only its exact host, or the whole site? | The exact host, with other hosts of the site one confirmation away. A script on a forgotten subdomain then gets nothing with one click. The cost is one more click on sites that log in on several hosts. The other products match the whole site by default. |
| EX-3 | Are there exceptions for `http`, such as `localhost` or a router at home? | None in version 1. Developers and people with old routers copy the password from the app. If an exception comes, it should cover only `localhost`, which never leaves the computer. |
| EX-4 | How does a login in a frame work? | Only through the popup, with a confirmation each time. It is safe against moved and covered frames, and frames cost nothing. The cost is two more clicks on sites that embed their login, and no menu there. A stored permission for a pair of sites could come later. |
| EX-5 | Does pairing need the master password? | Yes, like the approval of a device. A pairing gives lasting access to every login while the app is unlocked. |
| EX-6 | Should a person be able to require a confirmation in the app for chosen logins? | Yes, off by default. It is the strongest protection against a compromised extension, for example for a bank. It costs a change of window for each fill. |
| EX-7 | Are 10 logins in a minute and 60 in a day the right limits, and 10 and 60 sites with a login for matches? | Start with them, and count real use first. Low limits annoy people who set up a new computer. High ones help a compromised extension. |
| EX-8 | What happens with one-time codes? | A choice in the menu fills them. No automatic copy, because the clipboard is open to other programs. Bitwarden [copies the code by default](https://bitwarden.com/help/auto-fill-browser/), which saves a click on pages that the extension does not understand. |
| EX-9 | Does version 1 save new logins and generate passwords? | No. It should come next, started by a click in the menu and not by watching forms. Without it, a person creates logins in the app. It adds a way for a page to write into the vault, so it needs its own rules. |
| EX-10 | Should the popup search the whole vault? | No. The app is the place for that. A search would give a compromised extension a list of all items. The cost is a change to the app for everything that is not on the current site. |
| EX-11 | When does the extension support passkeys? | Not in version 1. Decide after the item types (P5), with a separate budget. People who already keep passkeys in 1Password cannot move completely before that, see P1. |
| EX-12 | Does the menu open by itself on a field that the page focuses? | No, only after an action by the person. Otherwise a page can open it more easily, and it could distract. The cost is one click or arrow key on pages that focus the field for the person. There is also no icon in the field. |
| EX-13 | Which shortcut is the default? | `Ctrl+Shift+L`, and `Command+Shift+L` on macOS. Bitwarden uses the same one to fill, so it is familiar. 1Password uses it to lock. A person can change it in Chrome. |
| EX-14 | Does the extension run on all `https` sites from the start? | Yes. With "on click", nothing works until the person selects the icon on each site. The documentation SHOULD explain that Chrome offers this setting. |
| EX-15 | Which browsers come after Chrome? | Only Chrome in version 1. Edge and Brave need little code, but each one is another place for the host's manifest and another browser to measure. |
| EX-16 | On which computer must the budgets hold? | Guilherme's MacBook, because the merge checks run there. It is fast, so a slow laptop has less room than the numbers suggest. A second set of limits on a slower computer would show this, if one is available. |
| EX-17 | How long does the link stay open without use? | 2 minutes. A shorter time saves memory. A longer one avoids the cold start, which is the slowest case that a person notices. |
| EX-18 | Who owns the store account and the signing key? | Guilherme, with a hardware security key for the account and the signing key on a separate device. It belongs to question O3. |
| EX-19 | Should a fill restart the auto-lock? | No. A person who only uses the browser then unlocks the app more often. With yes, a compromised extension could keep the app open. |
