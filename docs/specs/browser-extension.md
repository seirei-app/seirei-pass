# Browser extension

- Version: 1
- Status: Draft. The [vault core](../../vault/README.md) implements the parts that [Required changes](#required-changes-to-other-specs) marks as done. Nothing implements the extension, the host, or the protocol between them yet.

This page specifies the Seirei Pass extension for Chrome and other Chromium browsers. It covers the parts of the extension, its link to the desktop app, the rules for matching a website with a login, the inline menu, saving and generating passwords, and the performance budgets.

[Issue #29](https://github.com/seirei-app/seirei-pass/issues/29) records the first two decisions:

- Seirei Pass gets a browser extension.
- It must be very fast. Slowness is one of Guilherme's biggest complaints about the 1Password extension. The limits are therefore numbers that a check enforces.

On 2026-12-31, Guilherme also answered EX-1 to EX-32, and decided that a person can change the limits in the app. [Decisions](#decisions) lists the answers. Everything else on this page is a proposal that makes them concrete. [Open questions](#open-questions) lists the proposals that need an answer from Guilherme. [R-011](../empirical-research.md#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep), [R-012](../empirical-research.md#r-012-what-do-the-answers-to-ex-1-to-ex-19-need-from-browsers-and-operating-systems), and [R-013](../empirical-research.md#r-013-can-one-submit-listener-notice-a-login) have the sources and the measurements.

- [Summary](#summary)
- [What this design does not protect](#what-this-design-does-not-protect)
- [Parts](#parts)
- [Manifest](#manifest)
- [Content scripts](#content-scripts)
- [Link to the desktop app](#link-to-the-desktop-app)
- [Which login belongs to a page](#which-login-belongs-to-a-page)
- [Filling a login](#filling-a-login)
- [Saving and generating passwords](#saving-and-generating-passwords)
- [Passkeys](#passkeys)
- [Performance budgets](#performance-budgets)
- [Measurement](#measurement)
- [Threats and mitigations](#threats-and-mitigations)
- [Scenarios for the implementation](#scenarios-for-the-implementation)
- [Required changes to other specs](#required-changes-to-other-specs)
- [Rejected alternatives](#rejected-alternatives)
- [Decisions](#decisions)
- [Open questions](#open-questions)

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all capitals.

`enc` and the types are those of the [vault format](vault-format.md#encoding).

| Term | Meaning |
| --- | --- |
| App | The desktop app on an enrolled device |
| Worker | The extension's service worker |
| Detector | The small script that Chrome puts into the top document of every `https` and `http` page |
| Fill script | The larger script that the worker adds to one document when a person needs it |
| Menu | The list of logins under a field. It is a page of the extension in a frame. |
| Host | The native messaging host, a small program that Chrome starts and that forwards messages to the app |
| Origin | Scheme, host, and port, as Chrome reports them |
| Site | The registrable domain of a host, from the [Public Suffix List](https://publicsuffix.org/). It is also called eTLD+1. |

This page says "Chrome" for every [supported browser](#browsers-and-host-manifests), except where it names the files, the store, or the version of one browser.

## Summary

1. A person connects the extension to the app once, compares a code, and enters the master password in the app.
2. The detector waits in the top document of each `https` and `http` page. It listens for the focus and for a form that is sent, and looks once, while the browser is idle, for a login field. Frames get nothing.
3. If it finds one, it tells the worker. The worker connects to the app through the host, before the person needs it.
4. The person clicks the field or enters it with the Tab key. The worker asks the app for matches and gives the app the origin that Chrome reported.
5. The app compares the site of the page with the saved websites, and returns titles and usernames. The menu shows them.
6. The person chooses one. The app checks the origin again and returns that login only. The fill script writes it into the fields. On an `http` page, the app offers only logins that were saved for `http`, and the person confirms a warning first.
7. The popup also searches the whole vault by title and website.
8. To save or generate a password, the extension asks the app. The app shows its own window, and writes only after the person confirms there.
9. When the person sends a login form with a password that the vault does not have for this site, the app offers to save it in the same window. The person can turn this off for a website there.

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
        match["Origin matcher and search"]
        confirm["Confirmation window"]
        vault[("Vault and keys")]
    end
    field --> det
    det -->|"the person opened a login field or sent a login form"| worker
    worker -->|"origin from Chrome, encrypted"| host
    host --> match
    match --- vault
    match -->|"titles and usernames"| host
    host --> worker
    worker --> menu
    menu -->|"the person's choice"| worker
    worker -->|"one login, one document"| det
    host -->|"a login to save"| confirm
    confirm -->|"only after the person confirms"| vault
```

Four choices carry the design:

- **The app decides.** It holds the keys, the websites, and the Public Suffix List. The extension asks one question at a time.
- **The app writes.** No message from the browser changes the vault without a confirmation in the app.
- **Work follows the person.** The extension acts when the person enters a login field or sends a form. It does not watch the page for changes and does not scan it again. A page without a login field costs four listeners and one query, and its frames cost nothing.
- **The slow steps happen early.** The worker and the host start when a login field appears, not when the person focuses it.

## What this design does not protect

- **The page gets what the person fills in.** A script on that page can read it at once.
- **Every host of a site can get the login of that site.** If an attacker takes over a forgotten blog on `blog.example.com`, one choice in its menu gives them the login for `example.com`, without a second question. If the login has a one-time code, they can get that too. The mode [exact host](#websites) protects a single login against this. Another host then gets the login only if the person uses the shortcut there, picks the login, and confirms.
- **An `http` page has no protection on the network.** Anyone between the browser and the website can read what the person fills in, and can change the page before that. The [warning](#confirmations) is the only defense for a login that was saved for `http`. A login that was saved for `https` is never filled there. An `https` frame inside such a page [can get one](#confirmations), and an attacker on the network then controls the page around that frame.
- **A compromised extension can ask for logins.** It can claim any origin, and that the person used the shortcut. The app limits [how many and how fast](#limits-against-a-compromised-extension), and cannot tell a false origin from a real one. Below the limits, such an extension also learns usernames.
- **A compromised extension can list the vault.** With enough searches, it learns the title and the websites of every item while the app is unlocked. It can then ask for the most valuable logins first.
- **A compromised extension or a page can propose false values to save.** The person sees the host and the username in the app, but may not notice a wrong password.
- **The extension cannot tell whether a login worked.** After a typing mistake, it offers to save the wrong password. A page can also cause an offer with values of its own, if the person clicked or pressed a key there shortly before.
- **Malware with the user's privileges** is [out of scope](../threat-model.md#malware-with-the-users-privileges), as for the app.
- **A page can find out that the extension is installed**, for example when the menu opens. On a username field, the menu opens only if something matches, or if the app is locked or closed. The page can therefore also learn whether the person has a login for its site. It learns no title, no username, and not how many logins match.
- **JavaScript cannot erase a string.** A login stays in the memory of the browser until Chrome reuses it. The documentation MUST NOT claim otherwise.

## Parts

| Part | Where it runs | What it does | What it never has |
| --- | --- | --- | --- |
| Detector | Isolated world of the top document | Notices a login field, and reads a login form once when the person sends it. Tells the worker. | Any data from the vault |
| Fill script | Isolated world of one document, on demand | Places the menu, writes one login into the fields, and reads the fields when the person selects **Save this login** | A list of titles or usernames |
| Worker | Extension process | Talks to the app, and reads the origin from Chrome | A key of the vault, or anything from the vault on disk |
| Menu | Frame of the extension's origin, inside the page | Shows matches and takes the choice | A password or a one-time code before the choice |
| Popup | Extension page | Shows the state, the matches for the current tab, and the results of a [search](#popup) | A password, a one-time code, or more than 20 results at a time |
| Host | Native process, one for each connected browser profile | Forwards messages between Chrome and the app | Any key, or the content of a message |
| App | Desktop app | Matches origins, searches, releases logins, confirms and writes changes, copies to the clipboard, and holds everything | |

The extension MUST NOT store a login, a title, a username, the text of a search, or the address of a visited page in `chrome.storage`, IndexedDB, a cookie, a cache, or a log. This includes a login that the person typed. It stores only its [pairing](#pairing) and the times of its last attempts to connect. A page of the extension MUST NOT ask for the master password. The person always unlocks in the app.

The extension and its tests are written in TypeScript, without runtime packages ([EX-1](#decisions)). The host, the matcher, the search, and all cryptography on vault data are written in BLOOD.

## Manifest

| Key | Value | Reason |
| --- | --- | --- |
| `manifest_version` | 3 | |
| `minimum_chrome_version` | 137 | The first version with [Ed25519 in WebCrypto](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/sign), which [pairing](#pairing) needs |
| `permissions` | `nativeMessaging`, `scripting` | Reach the host. Add the fill script to one document. |
| `host_permissions` | `https://*/*` and `http://*/*` | Without them, the detector cannot run where a login form is. The extension asks for all sites at installation ([EX-14](#decisions)), and `http` pages can be filled ([EX-3](#decisions)). |
| `content_scripts` | The detector only, with `run_at: document_idle`, and not in frames | See [content scripts](#content-scripts) |
| `web_accessible_resources` | The menu page only, with `use_dynamic_url: true` | A page cannot guess the address |
| `externally_connectable` | `{"ids": []}` | Without this key, [every other extension can connect](https://developer.chrome.com/docs/extensions/reference/manifest/externally-connectable). |
| `content_security_policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'` for extension pages | No network, no inline code, and no WebAssembly |
| `commands` | One shortcut: `Command+Shift+L` on macOS and `Ctrl+Shift+L` on Linux | [EX-13](#decisions), see [shortcut](#shortcut) |

- The extension MUST NOT ask for another permission without a change to this table. The [budget check](#what-the-check-does) compares the manifest with a fixed list, so a new permission fails until someone reviews it.
- In particular, it does not use `tabs`, `webRequest`, `webNavigation`, `cookies`, `history`, `clipboardRead`, `clipboardWrite`, `storage`, or `management`. The [three products that we measured](../empirical-research.md#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep) ask for 8 to 16 permissions at installation.
- The [copy of a one-time code](#one-time-codes) needs no clipboard permission, because the app makes it.
- The documentation SHOULD explain that a person can narrow the site access in Chrome's settings, and that nothing then works on the other sites.
- The extension MUST NOT make a network request. Website icons, telemetry, and update checks are not part of it.
- It has no runtime package from npm. All code is in the package, and none is loaded later.

## Content scripts

### Detector

The detector is one file without a framework. It does exactly this:

1. It adds four passive listeners in the capture phase: `focusin`, `click`, `keyup`, and `submit`.
2. It checks whether the element that already has the focus is a login field. If so, it reports `warm`.
3. Otherwise, it asks for one idle callback, with a limit of 1 second. There it makes one `querySelector` call for password, username, and one-time code fields. If a field exists, it reports `warm`.

After that, it sends three kinds of report. Each one is a message to the worker, without the page address:

| Report | When | What the worker does |
| --- | --- | --- |
| `warm` | The first login field exists or gets the focus, at most once for each document | Connects to the app. It asks the app nothing. |
| `open` | A trusted `click` on a login field, or a trusted `keyup` of Tab or Down in one, while no menu is open | Adds the [fill script](#fill-script) and asks the app for matches |
| `submit` | The person sends a [login form](#submit-listener). It is the only report that contains a username and a password. | Passes them to the app once, as an [offer](#offer-to-save-after-a-login) |

The detector itself has to see the `click` and the `keyup`. If the worker is stopped, a script that it adds later comes too late for a short click.

These rules keep the cost low:

- The detector MUST NOT use an observer, such as a `MutationObserver`, a timer, a scroll or resize listener, or a layout query such as `getBoundingClientRect`.
- It MUST NOT add an element, an attribute, or a style to the page.
- It MUST NOT send a message in a document that has no login field, also when a form is sent there.
- It MUST NOT keep an open port, because a port can keep a page out of the back/forward cache.

A field that the page adds later needs no observer. The events reach the listeners when the person gets there. For a field in an open shadow tree, the detector reads the first element of `composedPath()`. Such a field gets no `warm` report before it has the focus, so the first menu there can be a [cold one](#performance-budgets).

A field is a login field if one of these is true:

- Its type is `password`.
- Its `autocomplete` contains `username`, `current-password`, or `one-time-code`.
- Its type is `text`, `email`, or `tel`, and its `name`, `id`, or `autocomplete` contains a word from a fixed list, such as `user`, `email`, `login`, or `otp`.

A `new-password` field has the type `password`, so it is a login field too. The menu there shows [**Generate a password**](#generate-a-password) first.

### Submit listener

One `submit` listener on the document notices a login ([EX-26](#decisions)). It has no other trigger. It does this in one pass, and then nothing more:

1. It stops unless the event is trusted and `navigator.userActivation.isActive` is true. A page can send a form by itself, and Chrome marks that event as trusted too. The second condition needs a click or a key press by the person shortly before.
2. It looks at the fields of the form that was sent. It ignores empty fields, fields for a one-time code, and fields for the security code of a payment card, also if their type is `password`. A field is for a one-time code if its `autocomplete` contains `one-time-code`, or if its `name` or `id` has a word that is `totp` or starts with `otp`, in upper or lower case. Words end at a character that is not a letter or a digit, and at a change of case as in `userOtp` or `OTPCode`. A name such as `rootPassword` therefore stays a password. A field is for a security code if its `autocomplete` contains `cc-csc`.
3. It stops unless exactly one password value remains. Two fields with the same value count as one, as in a registration. Two different values mean a form that changes a password, and the detector cannot know which one is new.
4. It takes the username from the last login field of the types `text`, `email`, and `tel` before the password. If there is none, the username is empty.
5. It sends one `submit` report. It MUST NOT wait for an answer, delay or change the event, or keep the values.

- The listener makes no layout query, so it can read a field that the person does not see. The page knows that value anyway.
- It MUST read values only in this listener. The detector never reads what the person types before that.
- The worker MUST keep the values only in memory, and only for one attempt to pass them on. It MUST NOT send them to a page, to the menu, or to the popup. If the app is locked, closed, or not paired, the worker drops them. It does not open the app, and does not ask the person to unlock it.
- Some logins cause no `submit` event that the listener can see: a page without a `form` element, a script that calls `form.submit()`, and a form inside a shadow tree. Frames have no detector. A login over two pages gives a password without a username. In all these cases the person can select [**Save this login**](#save-a-login).
- If the worker is stopped and the website answers faster than the worker starts, Chrome drops the report. In [our test](../empirical-research.md#r-013-can-one-submit-listener-notice-a-login), this happened each time with a local server that answered at once, and never with an answer after 300 ms or with a running worker. The `warm` and `open` reports start the worker, so this needs a pause of more than [2 minutes](#life-of-the-worker) before the form is sent. The form is usually gone then, so **Save this login** has nothing to read. The person adds the login in the app, or gets the offer at the next login. The detector MUST NOT use a timer or a port to avoid it.

### Frames

Login forms also live in frames, but most frames are advertisements. A script in every frame is expensive even if it is tiny: on a page with 20 empty frames, our detector alone added 45 ms of main-thread time when it ran in all of them, and 3 ms when it ran only in the top document.

An inline menu in a frame would also be unsafe. The page around the frame can move the whole frame under the pointer, and the menu inside cannot notice.

The extension therefore puts no script and no menu into frames by itself. A person fills a login in a frame only with the [popup](#popup), and confirms it each time ([EX-4](#decisions)). When the popup opens, the worker calls `chrome.scripting.executeScript` once, with `allFrames`, `injectImmediately`, and a small file from the package. That script sends one report if the active element of its document is a login field, and then ends.

- The worker takes the origin and the `documentId` from the `sender` of that report. It MUST NOT use the result of `executeScript`, because the result has no origin from Chrome.
- The popup shows each frame when its report arrives. It MUST NOT wait for the other frames, because one frame that never finishes loading would block it.

The worker MUST ignore a report whose `sender.origin` is the text `"null"`, which Chrome gives for a sandboxed document. The extension does not work in documents with an opaque origin, `about:blank`, `data:`, or `blob:`.

### Fill script

The worker adds the fill script with `chrome.scripting.executeScript` and the `documentId` of the report. The script then exists in that one document only. It runs after an `open` report, when the person uses the [shortcut](#shortcut), or when the person chooses a login, **Save this login**, or **Generate a password** in the popup. It never runs for a `warm` report.

- It finds the fields that belong together: those in the same form, or in the same document if there is no form.
- It places the menu and watches its position while it is open.
- It writes the login into the fields, and sends the `input` and `change` events that the page expects.
- It reads the values of a username and a password field only after the person selected [**Save this login**](#save-a-login), once for each such choice.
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

**BLOOD helps here.** The host is written in BLOOD, like the app. A throwaway host in BLOOD 0.0.28 had 354 KB. In a direct test it answered its first request about 4 ms after its start at the median, and the same program in Node needed 39 ms or more. We found these parts and gaps in the source at tag [`v0.0.30`](https://github.com/anomalyco/blood/tree/v0.0.30):

| Need | What exists |
| --- | --- |
| Socket for one user, and the peer's user ID | [`std.sys.Unix`](https://github.com/anomalyco/blood/blob/v0.0.30/std/sys/unix.blood) has `listen_with_mode` and `peer`, on Linux and macOS. On Windows every call fails, so Windows needs another way. |
| Parse a host, and convert an international name | [`std.url`](https://github.com/anomalyco/blood/tree/v0.0.30/std/url) |
| AES-256-GCM and Ed25519 | [`crypto.awslc`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/crypto/awslc/README.md). X25519 and HKDF are in our own [`crypto/`](../../crypto/README.md). The app reaches all of them through the vault core's [`Crypto`](../../vault/crypto.blood) interface, which has every operation that [pairing](#pairing) and sessions need. |
| Public Suffix List | Not found. The [vault core](../../vault/README.md) has its own copy and matcher. |
| Code signature of another process | Not found |

BLOOD also compiles to WebAssembly. The extension does not use it, because all matching and cryptography on vault data happen in the app.

### Browsers and host manifests

Version 1 supports Chrome, Edge, Brave, Chromium, and Vivaldi on macOS and Linux ([EX-15 and EX-20](#decisions)). Each browser finds the host through a manifest file, `<host name>.json`, in a folder of its own. We read these folders in documentation and source code, and tested none of them ourselves:

| Browser | macOS, current user | Linux, current user | Evidence |
| --- | --- | --- | --- |
| Chrome | `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/` | `~/.config/google-chrome/NativeMessagingHosts/` | [Chrome's documentation](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) |
| Chromium | `~/Library/Application Support/Chromium/NativeMessagingHosts/` | `~/.config/chromium/NativeMessagingHosts/` | The same page |
| Edge | `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/` | `~/.config/microsoft-edge/NativeMessagingHosts/` | [Microsoft's documentation](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging) |
| Brave | The folder of **Chrome** | `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/` | [Brave's source code](https://github.com/brave/brave-core/blob/79b23d86a1447271eb5b05150da4c4726c82cac2/app/brave_main_delegate.cc#L143-L164). We found no documentation by Brave. |
| Vivaldi | `~/Library/Application Support/Vivaldi/NativeMessagingHosts/` | `~/.config/vivaldi/NativeMessagingHosts/` | **Unverified.** Only other products name these folders, such as [KeePassXC](https://github.com/keepassxreboot/keepassxc-browser/wiki/Troubleshooting-guide). |

The folders for all users of a computer are listed here for completeness. The app does not write to them, because that needs an administrator:

| Browser | macOS, all users | Linux, all users |
| --- | --- | --- |
| Chrome | `/Library/Google/Chrome/NativeMessagingHosts/` | `/etc/opt/chrome/native-messaging-hosts/` |
| Chromium | `/Library/Application Support/Chromium/NativeMessagingHosts/` | `/etc/chromium/native-messaging-hosts/` |
| Edge | `/Library/Microsoft/Edge/NativeMessagingHosts/` | `/etc/opt/edge/native-messaging-hosts/` |
| Brave | The folder of Chrome, or the one of Chromium if Chrome's does not exist and Brave cannot create it (inferred from the source code) | The same rule |

These rules apply to every browser:

- The app writes a manifest only for a browser that the person connects under **Settings > Browser**. It MUST NOT write one for each browser that it finds. Chrome and Brave on macOS are the exception: they share one file, so connecting one also lets the other start the host. The app still refuses the other one, because it has no [pairing](#pairing).
- The app removes the manifest when the person disconnects the last browser that uses the file. Chrome and Brave share one file on macOS, so disconnecting one of them MUST NOT break the other.
- Only the user may write the manifest and the host program. The manifest names the host with an absolute path.
- On Linux, the app MUST use `$XDG_CONFIG_HOME` instead of `~/.config` if it is set. Chrome and Chromium also read `$CHROME_CONFIG_HOME` first. If the browser runs with other values than the app, it does not find the host, and the popup explains the setup.
- Chrome looks for the folder inside its user data directory, so a browser that was started with `--user-data-dir` uses another folder. Brave ignores this option for the host.
- Version 1 covers the stable release of each browser. Beta and developer releases have folders of their own. A browser from Snap or Flatpak is not supported, because its sandbox can stop it from starting a program outside. We did not test this.
- The extension is published only in the Chrome Web Store. [Edge](https://support.microsoft.com/en-us/edge/add-turn-off-or-remove-extensions-in-microsoft-edge) can install it from there. One store means one extension ID, so `allowed_origins` keeps its single entry ([EX-21](#decisions)).
- Every browser profile has its own [pairing](#pairing). Its default name contains the browser.
- A browser counts as supported only after the scenarios [BX-04, BX-06, BX-10, BX-19, BX-25, BX-32, and BX-35](#scenarios-for-the-implementation) passed with it on one operating system. The pull request names that system. The tests behind the menu's [click rules](#clicks) ran only in Chrome for Testing.

### Pairing

Chrome's `allowed_origins` stops other extensions. It does not tell the app which browser profile asks, and it does not tell the extension that the host is real. Pairing does both.

1. The person opens **Settings > Browser** in the unlocked app and selects **Connect**. The app accepts one attempt in the next 2 minutes. The person then selects **Connect** in the extension. The extension MUST NOT start or repeat an attempt by itself.
2. The extension makes an Ed25519 key pair that cannot be exported, and a 32-byte nonce. It sends `SHA-256(enc("seirei-pass/extension/v1/pair-commit", extension_key, nonce_e))`.
3. The app makes its own key pair for this pairing, and sends `app_key` and a 32-byte `nonce_a`.
4. The extension sends `extension_key` and `nonce_e`. The app checks them against step 2.
5. Both show a 6-digit code: the first 16 bytes of `SHA-256(enc("seirei-pass/extension/v1/pair-code", extension_key, app_key, nonce_e, nonce_a, extension_origin))` as a big-endian integer, modulo 10^6.
6. The person compares the codes and confirms on **both** sides that they match: in the extension with a button, and in the app with the master password. Both the code and the password are required ([EX-5](#decisions)). Each side stores the other's key only after its own confirmation. Otherwise it wipes the attempt.

Whoever stands between the two must choose a key in step 2 or 3 before it knows the other nonce. It therefore has one chance in a million for each attempt that the person starts.

The extension keeps its key pair in IndexedDB as a `CryptoKey` that cannot be exported, and the `app_key`.

The app keeps a **pairing object** in the account: a random `pairing_id`, a name, the extension's public key, the app's signing seed, and the time of the pairing. The account key seals it, like the device keys. The vault format defines [its bytes](vault-format.md#type-14-pairing).

The app makes the signing seed in step 3, before the person has confirmed anything. Until step 6, the seed is only in memory, in a type that is wiped. A failed or cancelled attempt, a new attempt, and a lock wipe it.

- The app stores a new pairing with one [commit](vault-format.md#commit-protocol), after the person confirmed it and before it tells the extension that the pairing worked. If the commit fails, ends as `Lost`, or stays `Unconfirmed` after another `save`, the app looks at the [state](vault-format.md#results-of-a-pairing) of the pairing. If it is not saved, the app removes the pairing and then reports that the pairing failed. The pairing is [blocked](vault-format.md#blocked-pairings) on the disk since before the commit, so it never signs again, also if the account is locked before the disk works again. The next commit that works leaves it out. If the disk refused the block file itself, the commit failed before it changed anything, also for the person's other edits. Removing the pairing then lets them be saved. If the removal is unconfirmed, the app MUST say that the result is unknown, and not that the pairing failed. This commit also saves the person's other edits, because the vault core has one commit for all changes.
- An account that is open as read-only cannot get a new pairing. Its stored pairings keep working until the person removes them.
- The app lists every pairing with its name, its day, and its last use since the app started. It MUST NOT write to the disk for a last use, because each write is a full commit.
- The person can remove a pairing without the master password. The app ends the session and wipes the signing seed at once, and it [blocks](vault-format.md#blocked-pairings) the pairing on the disk before it says that the pairing is removed. The pairing then never signs again, also if no commit works or the account is read-only. The next commit that works leaves the pairing out, and its object is deleted afterward. If the app cannot block the pairing, the pairing can come back at the next unlock, and it stays in the list as unconfirmed. The app MUST say so, and try again.
- A pairing belongs to one device. It never syncs, and it is not in a backup file.
- Someone who replaces the whole account with an [old copy](../threat-model.md#devices) also brings back a pairing that the person removed. The app cannot notice this (T20). The same is true for someone who deletes a [block file](vault-format.md#blocked-pairings).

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
| `match(origin, top_origin, ancestors, fields, shortcut)` | Up to 20 matches: a random handle, title, username, saved host, and whether a [confirmation](#confirmations) is needed. If `shortcut` is set, also the ["Exact host" logins for another host or port](#shortcut), each one marked. Never a password or a code. Titles and usernames are cut after 200 characters. |
| `search(text, origin, top_origin)` | Up to 20 results: a random handle, title, saved hosts, and whether the login matches the current tab. **Never a username, a password, a code, or another field.** Titles and hosts are cut after 200 characters. |
| `fill(handle, origin, top_origin, ancestors, fields, confirmed)` | The username, the password, or the current one-time code, and only the ones that `fields` names. Also whether the app [copied the code](#one-time-codes). The error `confirmation_needed` if `confirmed` is missing. The error `no_match` if the login does not belong to the page, for example a login for `https` on an `http` page. The error `too_large` if a value does not fit into a message. |
| `copy(handle, field)` | Nothing. The app copies the username, the password, or the current one-time code to the clipboard. The error `no_field` if the login has none, and `not_copied` if the app cannot write the clipboard. |
| `save(origin, top_origin, ancestors, username, password)` | `saved`, `rejected`, or an error, after the person decided [in the app](#save-a-login) |
| `generate(origin, top_origin, ancestors, username)` | The new password, after the person confirmed it [in the app](#generate-a-password) and the app stored it. Otherwise `rejected` or an error. |
| `offer(origin, username, password)` | Always the same empty answer, before the app compares anything. The app may then [offer to save the login](#offer-to-save-after-a-login). |
| `lock` | Nothing |

- For an origin that is neither `https` nor `http`, the app MUST answer `match` with nothing before it looks into the index.
- `origin` is `sender.origin` from Chrome, and `top_origin` comes from `sender.tab.url`. For a request from the popup, both come from the tab or from the report of the frame. The worker MUST NOT take either from the content of a message. `ancestors` comes from `location.ancestorOrigins`, because Chrome offers it to the worker only with another permission. Chrome warns that [content scripts are less trustworthy](https://developer.chrome.com/docs/extensions/develop/concepts/messaging#security-considerations) than the worker.
- A handle works for one origin, one session, and 2 minutes. The app MUST run the [matching rules](#which-login-belongs-to-a-page) again for `fill`, and decide again whether a confirmation is needed. This is also true for a handle from `search`. A handle for an "Exact host" login for another host or port comes only from a `match` with `shortcut`, and only from the top document.
- On a tab without an `https` or `http` page, such as a new tab, the popup knows no origin. `search` then has none, no result matches the tab, and the handles work only for `copy`.
- Each `fill` and each `copy` releases one login. There is no request for several.
- The app calculates the one-time code. The secret behind it never leaves the app.
- There is no request for all items, for an item by its ID, or for a field that is not a username, a password, or a code. No request reads or changes a setting, a [limit](#change-the-limits), or the [websites without save offers](#websites-without-save-offers), and no answer contains one of them.

### Limits against a compromised extension

The app counts for each pairing. These are the limits. The defaults are decided, and a person can [change them in the app](#change-the-limits).

| What the app counts | Default | Highest value | Above the limit | Decided in |
| --- | --- | --- | --- | --- |
| Different items whose login the app releases, by `fill` and `copy` together | 20 in a minute, 120 in a day | 200 and 1,200 | Each further one needs a confirmation in the app. | EX-7 |
| Different sites for which `match` returns logins | 20 in a minute, 120 in a day | 200 and 1,200 | The app asks the person, and answers with nothing until they agree there. | EX-7 |
| Searches | 60 in a minute | 600 | The app asks the person. | EX-24 |
| Windows for a [save, an update, a generated password, or an offer](#rules-for-every-write) | 5 in a minute, 50 in a day | 50 and 500 | The app refuses without a window. | EX-25 |
| All other [confirmation windows](#confirmations) that the browser causes | 10 in a minute | 100 | The app refuses without a window. | EX-25 |

- If the app has to ask and [another window](#confirmations) is open, the answer is `busy`. An extension can still try as many sites as it likes, but `match` gives it usernames only up to the limit.
- A `match` that finds nothing does not count ([EX-7](#decisions)). Otherwise a web page could use up the limit, by sending a window through many login pages, and so switch off filling.
- **These limits do not hide the list of items.** A `search` gives titles and hosts, and an extension can search for each letter in turn. The app gives at most 20 results and no second page. The limit slows a collector down and does not stop it.
- The app counts in memory, with a clock that never runs backward. A lock does not reset the counts, but it wipes the list of sites behind them, so a site can count twice. A restart of the app resets them. An extension cannot cause one.
- The app shows the last fills, copies, and saves with time and host. It keeps this list only in memory, and wipes it on lock.
- A person can mark a login so that every fill needs a confirmation in the app. This setting is off by default ([EX-6](#decisions)). It also covers a copy that the browser asks for ([EX-24](#decisions)), because a copy would otherwise be a way around it.
- No request from the extension restarts the timer of the auto-lock ([EX-19](#decisions)). Otherwise the extension could keep the app unlocked forever.

### Change the limits

The numbers above are defaults. A person can change them, and **only in the settings of the desktop app** ([decided](#decisions) on 2026-12-31). The rest of this section makes that concrete.

- The unlocked app shows the limits under **Settings > Browser**. Nothing else changes them: no message from the extension, no web page, no command of `seirei`, no environment variable, no configuration file, and no other device.
- **To change a limit, the person enters the master password** ([EX-30](#decisions)). This page applies it to every change: a higher value, a lower one, and the way back to the default. A higher limit gives a compromised extension more, for as long as the setting lasts, like a new pairing does. The answer can also mean only higher values, see [EX-33](#open-questions). To stop the extension at once, the person removes the [pairing](#pairing), which needs no password.
- Each value is a whole number from 1 to the highest value in the table, which is ten times the default ([EX-30](#decisions)). There is no value for "no limit". The app MUST say, next to a value above the default, that a compromised extension could get more.
- The app keeps the values in one object of the account, sealed with the account key and listed in the manifest. [XV-9](#vault-format) lists what the vault format needs. A program that cannot open the account therefore cannot read or change them unnoticed. Someone who replaces the whole account with an [old copy](../threat-model.md#devices) also brings back its old limits.
- The values apply to all pairings of this account on this device. They never sync, and they are not in a backup file. A new or restored device starts with the defaults.
- The app stores a change with one [commit](vault-format.md#commit-protocol). Until the commit is confirmed on the disk, the lower of the old and the new value applies.
- A change does not reset what the app has counted.
- An account without this object uses the defaults. If the object is damaged, the app MUST NOT fall back to the defaults, because the person may have chosen lower values. It reports the damage and refuses every request from the browser. The format already opens such an account as read-only.
- An account that is read-only keeps its limits.

### When the app is locked, closed, or missing

| State | What the person sees in the menu and the popup | What the extension does |
| --- | --- | --- |
| Unlocked | The matches. On a password field also **Save this login** and **Generate a password**. | It can also send an [offer](#offer-to-save-after-a-login). |
| Locked | One row: "Unlock Seirei Pass" | A click brings the app to the front. After the unlock, the menu shows the matches if the same field still has the focus. |
| Closed | One row: "Open Seirei Pass" | A click sends `open_app`. |
| Host missing, or never paired | Nothing in the page. The popup explains the setup. | The worker does not try again for one hour, or until the person opens the popup. |
| The connection breaks | The menu closes. | The worker connects again at the next report, at most 3 times in a minute. |

Chrome can stop the worker at any time, so the extension stores the times of its last attempts next to its pairing. They say nothing about a website.

The extension has no offline mode. Without the app it fills nothing.

### Life of the worker

Chrome stops a worker [after 30 seconds without an event](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle). An open native messaging port [keeps it alive](https://developer.chrome.com/blog/longer-esw-lifetimes).

- The worker opens the port at the first report, when the popup opens, or when the person uses the shortcut.
- It closes the port after 2 minutes without a request ([EX-17](#decisions)). The host then exits, and Chrome stops the worker. While the app waits for a [confirmation](#confirmations), the link is not idle.
- The worker MUST work after Chrome stops it at any moment. It MUST register its listeners before its first `await`, and keep nothing in memory that it cannot ask for again. The values of a `submit` report are the only exception. If the worker stops before it passes them on, they are lost.
- It MUST NOT use an alarm or an empty message to stay alive.

## Which login belongs to a page

The app applies these rules, not the extension. It has one matcher, and the [scenarios](#scenarios-for-the-implementation) test it with generated origins.

### Index of websites

The [vault core](../../vault/README.md) keeps saved items encrypted on the disk and opens one at a time. Opening all of them for each `match` would be too slow. In a test, one item took 13 to 17 microseconds, so 5,000 items would need about 70 ms.

- After an unlock, the app reads each active item of every vault once and builds an index: title, websites with their modes, vault, and item ID. It holds nothing else of an item.
- For a `match`, the app looks into the index and then opens only the items that match, at most 20, for their usernames.
- For a `search`, the app looks for the text in the titles and hosts of the index, and opens no item. It MUST NOT search in usernames, notes, or other fields, because a result would then reveal them. Vault settings and device names are never results.
- The app updates the index with each edit. An item that was deleted leaves it at once.
- A title and a saved website are private. The index MUST be in a type that is wiped, and the app MUST wipe it on lock. It MUST NOT be written to the disk.
- Until the index is complete, `match`, `search`, and the check of an `offer` wait. The app builds it outside the thread that draws the interface.
- The app builds it in short steps, and can use the account between two of them. An edit during the build counts at once. Until the last step, a query reports that the index is not ready. It never gives a part of the results, and never opens the items itself.
- An item that the app cannot read is not in the index. The app already [reports](vault-format.md#opening-an-account) it. If a read fails only during the build, the app MUST report it too, and can try again. It tries the item that waited longest first, so that one item that stays unreadable never blocks the others.
- For an item [in conflict](sync-protocol.md#merge-rules), the app uses the displayed version, and the menu says that the login has a conflict.

These details were open. They are recommended defaults, taken in [issue #51](https://github.com/seirei-app/seirei-pass/issues/51):

- **Text of a search.** The app cuts spaces, tabs, and line breaks at both ends and looks for the rest as one piece. Upper and lower case count as equal, by the simple case folding of Unicode, and so do the composed and the decomposed form of a character. Accents count, so `cafe` does not find `Café`. This holds for each letter that Unicode has with its accent as one character. An empty text, a text above 1,024 bytes, and one that is not UTF-8 find nothing.
- **Hosts in a search.** The app looks in the host of every saved website, in all three modes, without the scheme and the port. An international name is found in its `xn--` form only.
- **Order of a search.** First the titles that start with the text, then the other titles that contain it, then the items where only a host contains it. Inside each group, the folded title decides, and then the vault and the item ID.
- **Order of a match.** First the logins that are saved for the host of the page, then those for another host of the site, then the "Exact host" logins that only the [shortcut](#shortcut) lists. Inside each group, as above. The limit of 20 covers all three groups together.
- **Several websites.** A login appears once, with the website that comes first in this order.

### Websites

A login has a list of websites. Each one is an origin and a mode:

| Mode | Matches |
| --- | --- |
| Same site (default) | Every host of the same site on the standard port, 443 for `https` and 80 for `http`. Also the saved host on its saved port. |
| Exact host | The same host and port, and nothing else. Where only "Same site" would match, the extension offers nothing by itself, and the [shortcut](#shortcut) lists the login. |
| Never | Nothing. The app remembers that the person does not want this website. |

"Same site" fills on the whole site without a confirmation ([EX-2](#decisions)). A person can choose "Exact host" for a single login. [EX-23](#decisions) decides three details:

- Another port never matches, because it can belong to another program. Only the standard port and the saved port do.
- On another host of the site, or on the standard port if another port was saved, the extension never offers an "Exact host" login by itself. The menu lists it only after the [shortcut](#shortcut), so that the person can still choose it.
- The shortcut never fills at once on another host of the site, in either mode. It fills an "Exact host" login at once only on its own host and port.

### Rules

1. The scheme of the document MUST be `https` or `http`. An opaque origin matches nothing.
2. The app MUST parse the origin itself, and reject one that is not in the form that the [URL standard](https://url.spec.whatwg.org/) gives. It compares hosts as lowercase ASCII, so `xn--` names never look equal to another name. It does not check that such a label decodes, and the URL parser of Node does not either. The label equals only itself. An origin has at most 300 bytes, as in [XV-1](#vault-format).
3. The app compares whole labels. `example.com.evil.test` and `notexample.com` do not match `example.com`.
4. The site is the public suffix and one more label, with both sections of the Public Suffix List. `alice.github.io` and `bob.github.io` are therefore two sites. If no rule of the list matches, the last label is the suffix, as the [algorithm of the list](https://github.com/publicsuffix/list/wiki/Format) says.
5. An IP address, a name with one label such as `localhost`, and a host that is itself a public suffix match only as an exact host, in every mode. So does a host with an empty label, such as `example.com.` with a dot at the end.
6. The app MUST NOT have a list of hosts that count as equal, such as two domains of one company. The person adds a second website to the login instead.
7. **A website that was saved for `https` never matches a document on `http`** ([EX-22](#decisions)). No confirmation and no setting changes this. A website that was saved for `http` matches on both schemes, and the standard ports of `https` and `http` then count as the same port. Port 443 on `http` and port 80 on `https` are not standard ports. If the document or a page around it is on `http`, every fill needs a [confirmation](#confirmations) ([EX-3](#decisions)). This includes `localhost` and a router at home.
8. If a login has several websites, each one is compared on its own.
9. The app never offers "looks similar" results for a page. If nothing matches, the menu opens only on a password field, with **Save this login** and **Generate a password**.

The Public Suffix List ships with the app and changes only with an app update. The app MUST NOT download it, because it makes no network request except for sync. **An old list is a real risk with "Same site".** If a new hosting service is missing from it, two customers of that service look like one site, and the page of one gets the login of the other after one choice. The menu therefore shows [both hosts](#menu) when they differ. Each app release SHOULD contain the current list.

### Logins in frames

The app matches the origin of the **frame**, never the one of the page around it. Every fill into a frame needs a [confirmation](#confirmations) in the popup, also if both origins are the same ([EX-4](#decisions)). If the frame is on `http`, the confirmation contains the warning for `http` too. If only a page around it is on `http`, the confirmation says [that](#confirmations) instead.

A page that controls its own process can lie about `ancestors`, but not about its own origin or the one of the tab.

### Confirmations

A fill on `https` in the top document needs no confirmation if the login matches the page. These cases do, every time:

| Case | Where the person confirms |
| --- | --- |
| The document or a page around it is on `http` | Menu or popup |
| The login goes into a frame | Popup |
| The login has the mode "Exact host", and the person picked it on another host or port after the [shortcut](#shortcut) | Menu |
| The login has the setting "confirm in the app before filling" | App |
| A [limit](#limits-against-a-compromised-extension) is reached | App |
| The app saves or updates a login | App, see [saving](#rules-for-every-write) |

A confirmation in the menu or the popup replaces the content there. It names every host in full: the one that the login is saved for, the one that gets it, and for a frame also the one of the tab. For example: "This login is saved for `accounts.example.com`. Fill it on `accounts.example.com`, inside the page `shop.test`?" The person must select **Fill** there. In the menu, the rules for [clicks](#clicks) apply again from the start. If several cases apply, the menu or the popup names all of its cases in one step, and the app then asks for its own.

For `http`, the text MUST say what can happen, for example: "**This page is not encrypted.** Anyone on the network can read what you fill in, and can change this page. Fill the login for `http://router.example` anyway?" For an "Exact host" login, it MUST say that the person limited the login to one host, for example: "You saved this login only for `accounts.example.com`. This page is `blog.example.com`. Fill it here anyway?" If a port is not the standard one, the text and the menu show it with the host. The first focus is on **Cancel**. There MUST NOT be a way to skip or remember one of these confirmations.

A login that was saved for `https` gets no confirmation on an `http` page, because it is never filled there. If the top document is on `http`, the menu and the popup say that Seirei Pass fills only logins that were saved for `http` into this page. They always show the same text there, so it does not reveal whether another login exists. If the website has moved to `https`, the person opens that page. If a login really belongs to `http`, the person adds that website in the app. This text is about the page itself. The popup lists an `https` frame separately, with the logins that match the frame.

An `https` frame inside an `http` page is a document on `https`, so a login for `https` matches it. The person can fill it there, but only from the popup, and only after a confirmation that names the frame, the page, and the missing encryption of the page ([EX-32](#decisions)). [EX-22](#decisions) still holds for the `http` page itself. The frame gets the login over an encrypted connection, so the text for `http` above would be wrong here. The text MUST say what is not encrypted, for example: "**The page around this login is not encrypted.** Anyone on the network can change `http://shop.test` and what it says about this login. Fill the login for `https://accounts.example.com` into the frame of `https://accounts.example.com` anyway?"

The app also marks the fill as confirmed in its list. It cannot check a confirmation in the menu or the popup, because a [compromised extension](#what-this-design-does-not-protect) can claim one. Only a confirmation in the app holds against it.

These rules hold for **every** confirmation window that the app opens because of the browser, for a fill, a copy, a reached limit, or a write:

- Only one such window is open at a time. A second request that needs a window gets the error `busy`. An [offer](#offer-to-save-after-a-login) is the exception, because nobody asked for it. It gives way to other requests, see [when an offer closes](#when-an-offer-closes). The window closes with the answer "no" after 2 minutes, when the app locks, and when the session ends.
- The window ignores every key and click in its first 500 ms, and its first focus is on **Cancel**. Otherwise a key that the person pressed for the page could confirm it.
- A window can close while the person reads it, for example because another request replaces an offer, or because the extension ends its session. If the next window opens less than 2 seconds after a window closed without an action by the person, it ignores every key and click for its first **2 seconds**, and says first that this is another request. Otherwise a compromised extension could put its own request under a click on **Save**. The number is a proposal, see [EX-35](#open-questions).
- For fills, copies, matches, and searches together, the app opens at most 10 windows in a minute for each pairing ([EX-25](#decisions)). After that, it refuses without a window, and the popup says why. Otherwise a compromised extension could open windows until the person agrees to one. Writes have [their own number](#rules-for-every-write). A person can [change both](#change-the-limits).

## Filling a login

Nothing is ever filled when a page loads. Every fill follows a choice in the menu or the popup, or the shortcut.

### Menu

The menu exists only in the top document. The fill script adds one element to it. It has a closed shadow tree with the menu's frame, and it opens in the top layer with the popover API. The frame is a page of the extension, so a script of the web page cannot read it or click in it. The menu receives the matches directly from the worker.

The worker makes a random token for each menu and gives it to the fill script, which puts it into the fragment of the frame's address. The menu sends it to the worker once. The worker accepts it once, only from a menu page in the same tab, and connects this frame with the `documentId` that asked. A menu page without a valid token stays empty. The menu MUST ignore window messages, and MUST NOT send any to the page.

- The menu opens under the field after an `open` report, which always follows an action by the person on that field, or after the [shortcut](#shortcut). Only the shortcut adds ["Exact host" logins for another host or port](#shortcut). If a page sets the focus by itself, nothing opens, and the app gets no question. The first click or Down key in the field then opens the menu ([EX-12](#decisions)). There is no icon in the field.
- A page can still arrange such a click, for example with a label. An open menu is therefore no proof that the person wanted it. Only the rules for [clicks](#clicks) protect the login.
- The menu has a fixed size that does not depend on the number of matches, and scrolls. The page can read the size of its element.
- If the field is in a modal dialog, the element MUST be inside that dialog. Chrome does not deliver clicks to anything outside it.
- It shows the title, the username, and the saved host. It shows matches for the exact host first. If the saved host and the host of the page differ, it shows both.
- On a password field, it also shows **Save this login** and **Generate a password**. The [click rules](#clicks) apply to them as well.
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

Condition 3 comes from the page's process. A page that controls that process can lie about it and move the menu under the pointer. It then gets a login of its own site with a click that the person meant for something else. Conditions 1 and 2 do not depend on that process.

We tested the browser's part in Chrome for Testing 153. A page's overlay turned `isVisible` to false, even a transparent one, and so did opacity and scaling of the menu's element. A `clip-path` on the element did not. It only lowered the ratio, so the ratio is a separate condition. Moving the element caused no report at all, which is why condition 3 exists. A page that fades its `html` or `body` element does not fade the menu, because the menu is in the top layer.

### Writing the values

- The fill script writes only into fields of its own document that the person could see: rendered, not transparent, and at least 10 by 10 pixels. It MUST NOT write into any other field.
- It writes only what the app returned for this document. The worker sends the answer to the `documentId` that asked, so a page that navigates in between gets nothing.
- It never submits the form.

### Shortcut

The default is `Command+Shift+L` on macOS and `Ctrl+Shift+L` on Linux ([EX-13](#decisions)). A person can change it in the browser.

The shortcut asks the app for the matches, and also for the "Exact host" logins of the site that do not match this host or port. It fills at once if the answer has exactly one login, this login matches the page under its own mode, its saved host is the host of the page, and no confirmation is needed. Otherwise it opens the menu, or the popup if the focus is in a frame. On an `http` page it therefore never fills at once.

The menu then lists two more kinds of login ([EX-23](#decisions)):

- A "Same site" login of another host. The person sees [both hosts](#menu) and picks the login there. This is a choice and not a confirmation.
- An "Exact host" login for another host of the site, or for another port. It is below the others, with the text "Saved only for" and its host. Picking it opens a [confirmation](#confirmations) each time, because the person limited this login on purpose, and the page can be the forgotten blog that the mode protects against.

The menu lists such an "Exact host" login only if "Same site" would match, so another site, a port that is neither the standard one nor the saved one, and an `http` page for an `https` login still get nothing. It never does so after a click or a key in the field, in the popup, or in a frame. The app cannot check that the person used the shortcut, because a [compromised extension](#what-this-design-does-not-protect) can claim it.

The [limits](#limits-against-a-compromised-extension) apply. A web page cannot trigger the shortcut, because Chrome handles the keys.

Chrome does not assign the default if [another extension](https://developer.chrome.com/docs/extensions/reference/api/commands) already uses it, and some shortcuts of the browser always win. The popup MUST show the shortcut that `commands.getAll()` reports, and say so if there is none. In Edge on Windows, [`Ctrl+Shift+L` pastes and searches](https://support.microsoft.com/en-us/microsoft-edge/keyboard-shortcuts-in-microsoft-edge-50d3edab-30d9-c7e4-21ce-37fe2713cfad). That page does not cover Linux, and we did not test which one wins in any browser.

### One-time codes

When the person picks a login that has a one-time code, two things happen ([EX-8](#decisions)):

1. The fill script writes the code into the code field, if the page has a visible one. This can happen together with the username and the password.
2. The **app** copies the same code to the clipboard, also if the page has no code field. Many sites ask for the code on their next page. GNOME on Wayland is the exception, see below.

When the focused field is for a one-time code, the menu shows the logins that have one, with the current code hidden. If the code has less than 3 seconds left, the app uses the next one after the change, for both steps.

These rules cover the copy:

- The app copies only after every [confirmation](#confirmations) that the fill needs.
- The app MUST mark the copy as secret where the operating system has a way to do so. On macOS that is the type [`org.nspasteboard.ConcealedType`](https://nspasteboard.org/), and the app SHOULD also use `NSPasteboardContentsCurrentHostOnly`, which keeps the copy off the person's other devices. On Linux it is the type `x-kde-passwordManagerHint` with the value `secret`. Both types are conventions between programs. A program that ignores them still reads the code.
- The app clears the copy like every other one: after the clipboard delay, and only if the clipboard still holds this value. [TM10](../threat-model.md#open-questions) decides the delay.
- The extension MUST NOT copy anything itself. It could not mark the copy, and it would need another permission.
- **On GNOME with Wayland, the code is only filled** ([EX-29](#decisions)). A program there can set the clipboard only with [an input event of its own](https://wayland.app/protocols/wayland), and the person is in the browser at that time. The app does not try, and does not take the focus to make it possible. The menu or the popup says that the code was not copied. After a fill with the [shortcut](#shortcut), neither is open, so the menu opens with only this message. On a page without a code field, the person opens the menu again when the website asks for the code.
- If the copy fails on another desktop, the same applies: the fill still happens, and the person gets the message in the same place. KDE has a [protocol without this rule](https://wayland.app/protocols/ext-data-control-v1). Nobody has tested either desktop with the app.

A copy replaces what the person had on the clipboard before. That is the cost of EX-8.

BLOOD 0.0.30 can write text to the clipboard, but [without either mark](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/ui/mac/shell_mac.m), so the app needs its own binding.

### Popup

The popup shows the state of the app, the matches for the current tab, a search field, and buttons to save a login, to generate a password, to lock the app, and to open it. If a frame has a login field, the popup lists its host separately, and a fill there needs a [confirmation](#confirmations). A web page cannot cover or move the popup. It is one static page without a framework.

The search field covers all items of all vaults ([EX-10](#decisions)):

- A result shows the title and the saved hosts, and nothing else. The popup asks for a secret only when the person picks one result, and the [limits](#limits-against-a-compromised-extension) count each one.
- If the login matches the current tab, picking it fills it, with the same rules and confirmations as a match.
- If it does not match, **the extension MUST NOT fill it**, not even with a confirmation. The popup offers to copy the username, the password, or the one-time code. The app makes the copy, with the [same marks and the same clearing](#one-time-codes), so the value never enters the browser. [EX-24](#decisions) decides this. If the app cannot copy, as for a [code on GNOME](#one-time-codes), the popup says so.
- The popup sends one `search` for each change of the text, and drops the answers to older ones. It MUST NOT keep results after it closes.

## Saving and generating passwords

Version 1 can save new logins and generate passwords from the browser ([EX-9](#decisions)). The extension only asks. **The app writes, and only after the person confirmed this one change in the app's own window.**

A person starts both with a click or a key press in the menu on a password field, or in the popup. In a frame, both work only from the popup. The app also [offers to save](#offer-to-save-after-a-login) a login after the person sent a login form ([EX-26](#decisions)). The extension does not watch what the person types. It reads a form once, at the moment when the person sends it.

### Save a login

1. The person selects **Save this login**. The fill script reads the visible username and password fields that belong together, once, and the worker sends `save`.
2. The app checks the [rules](#rules-for-every-write), and opens its confirmation window in front.
3. The window shows the scheme and the full host, the site on which the login will be filled, the username, the vault, and whether the login is new or replaces a password. The password is hidden, with a button to show it. The title is the host until the person changes it.
4. If logins of this page exist, the person chooses in the window between a new login and the update of one of them. The extension cannot choose. On an `http` page, a login that was saved for `https` does not match, so the page cannot replace its password. The window then says that a login for `https` exists.
5. After **Save**, the app makes one [commit](vault-format.md#commit-protocol). It answers `saved` only after the commit is confirmed on the disk.

### Offer to save after a login

1. The person sends a login form. The [submit listener](#submit-listener) reports it, and the worker sends `offer`. The origin comes from Chrome, as for every request.
2. The app sends its answer at once. It then checks the [rules](#rules-for-every-write), and compares the password with the logins of this site.
3. **If the vault has the password for this site, nothing happens.** Otherwise the app opens the window of [**Save this login**](#save-a-login), with the same contents and choices. It says that the website may not have accepted the password.
4. Nothing is saved unless the person selects **Save** there ([EX-9](#decisions)).

These rules cover an offer:

- "The vault has the password" means that a login of the same site, or of the same host if [rule 5](#rules) applies, has it, as its current password or as one of the [last 5](#rules-for-every-write). Here the site alone counts, and the mode, the port, and the scheme do not. The app compares in constant time. It does not look at the logins of other sites, because a page could then find out whether the person uses a password somewhere else.
- A second account with the same password on the same site therefore causes no offer. The person can still select **Save this login**.
- If a login has the host of the page with the mode "Never", or the person turned offers off for [this website](#websites-without-save-offers), the app makes no offer.
- Neither the answer nor its timing tells the extension what the app found. **The limit does, slowly.** A compromised extension can use up most of the windows, send an offer with a guess, and then see whether the next `save` still gets a window. Each guess costs windows that the person sees. The app checks one `offer` at a time. While it does, it keeps only the newest one that waits.
- Each offer that opens a window counts toward the [limits for saves](#limits-against-a-compromised-extension) ([EX-25](#decisions)). At the limit, the app makes no more offers, and the popup says so.
- The window of an offer SHOULD NOT take the focus from the browser. The person did not ask for it, and may already type a code on the next page. The page could also notice the lost focus, and so test whether a password is in the vault. Where the operating system gives a new window the focus, the rule about the [first 500 ms](#confirmations) still protects the person, and the page can notice it. Nobody has tested what BLOOD can do here.
- An offer MUST NOT block anything. The next section says when it closes.
- The page and the extension show nothing.
- Only the window of an offer has the button **Never for this website**, see [websites without save offers](#websites-without-save-offers).
- The detector cannot recognize every field for a code. If a website asks for a code in a password field that looks like any other, the app offers the code as a password, and the right offer for this site is gone. The window says that the website may not have accepted the password, and an update keeps the old one.

### When an offer closes

These rules hold for all pairings together, because only one window is open at a time. "The same site" is the site of the page, or the host if [rule 5](#rules) applies.

1. **A newer offer for the same site ends every older one for it at once**, before the app compares its password. This holds for an offer that is open, that waits, or that the app still checks. It also holds if the newer one opens no window, because the vault has its password or the [limit](#limits-against-a-compromised-extension) is reached. After a typing mistake, the wrong password is therefore gone as soon as the app gets the right one.
2. **A newer offer for another site closes an open one only if it opens a window itself.** A login to a mailbox whose password is in the vault therefore does not remove the offer for a new account. A mistyped password for the mailbox does.
3. **Any other request closes an open offer only if the app opens a window for it.** A request that needs no window, or that the app refuses, closes nothing.
4. **A window that is not an offer stops all offers.** When it opens, the app drops every offer that waits or that it still checks. While it is open, also during its commit, the app drops each offer that arrives.
5. After the person selected **Save** or **Never for this website** in an offer, no request and no newer offer closes its window until the commit has ended. A newer offer waits until then, and any other request that needs a window gets `busy`. A lock and the end of the session still close the window at once. The commit then ends in one of its [usual ways](#rules-for-every-write).

An offer that closes by these rules has the answer "no". The app wipes the username and the password of each offer that it drops or that ends without **Save**, drops all offers when it locks, and drops those of a session when that session ends. A compromised extension can close an open offer by rules 1 to 3. After a click, a page of the same site can do so by rule 1, and a page of any other site by rule 2, with an invented password that opens a window. The person then has to select **Save this login**, or gets the offer at the next login.

### Websites without save offers

[EX-31](#decisions) decides these rules:

- The save offer has a button **Never for this website** in version 1. A website that is marked "never" gets no save offers.
- Only the person's click can add a website. A page or the extension can never add one on its own.
- The settings of the desktop app show the list, and the person can edit it there to undo an entry.
- The app stores the list in the vault, like other settings.

The rules below are additions of this page that make the decision concrete:

- **An entry covers the site of the page**, with every host, port, and scheme, because an offer compares the logins of the whole site too. If [rule 5](#rules) applies to the host, the entry covers that host only. The window MUST name the site or the host at the button, say that the choice covers all pages of it, and say that the person can undo it in the settings.
- **An entry stops offers and nothing else**, for new logins and for changed passwords. Filling, **Save this login**, and **Generate a password** work as before. The [mode "Never"](#websites) is different: it belongs to a website of a saved login, which then matches nothing.
- The button is in the app's own window, so a page cannot cover it or click it. The rules for [every confirmation window](#confirmations) protect it too: it ignores the first 500 ms, and the first focus is on **Cancel**. The person can also select it with the keyboard.
- No message, no command of `seirei`, and no agent can add or remove an entry, and no answer contains one. The app MUST NOT tell the extension that a website is on the list. The detector therefore still reports the form there. As for a password, [the limit](#offer-to-save-after-a-login) can slowly show a compromised extension that a website is on the list.
- The app looks at the list after its answer and before it compares a password. If the site is on the list, the app wipes the username and the password, and opens no window. Such an offer does not count toward the [limits for saves](#limits-against-a-compromised-extension).
- The button saves no login, and adds the entry with one [commit](vault-format.md#commit-protocol). The window closes when the commit has ended. The click is the confirmation that [every write](#rules-for-every-write) needs.
- The list is under **Settings > Browser**. To remove an entry, the person needs no master password, because an offer alone changes nothing. The settings cannot add an entry.
- Adding and removing an entry end in one of the ways that [every write](#rules-for-every-write) has:
  - **Success.** The change counts.
  - **`Rejected` or `Failed`.** The app undoes the change in memory, and says that the list did not change.
  - **Unconfirmed.** The app calls `save` again. If that does not confirm it, the change counts, and the app says that a power loss can undo it.
  - **`Lost`.** The account becomes read-only, and the app says so. It then makes no offers at all.
- The app keeps the list in one object of the account, sealed with the account key, like the [limits](#change-the-limits). It is not inside one of the vaults of the account. [XV-10](#vault-format) lists what the vault format needs. The list applies to all pairings of this account on this device. It does not sync, and it is not in a backup file. This is a proposal, see [EX-34](#open-questions).
- The list has at most 1,000 entries. If it is full, the window says so in place of the button.
- The list can show where a person has an account. In memory, it MUST be in a type that is wiped, and the app MUST wipe it on lock.
- If the object is damaged, the app reports it and makes no offers. It MUST NOT treat the list as empty. The format already opens such an account as read-only.
- If a new Public Suffix List changes the site of a page, an old entry no longer matches it, and the offers come back.

### Generate a password

1. The person selects **Generate a password**. The worker sends `generate`, with the username if the form has one.
2. The app makes the password from the random generator of the operating system. The same window opens, with the length and the kinds of characters as choices.
3. After **Save**, the app commits first. Only then does it return the password, and the fill script writes it into the visible password fields for a new password, including the one that repeats it.

A generated password is therefore in the vault before a website can know it. If the page is gone by then, nothing is lost. The cost is that a login exists even if the registration then fails.

### Rules for every write

- Nothing changes in the vault before the person confirms. There MUST NOT be a setting that skips this.
- The website of the login is the origin that Chrome reported. It MUST NOT come from the content of the page. A new login has the mode "Same site". The window warns if the page is on `http`, and names both hosts for a frame.
- An update changes the password only. It never changes the title, the username, the websites, their modes, or the setting of [EX-6](#decisions).
- An update keeps the password that it replaces, so that a false or failed change does not lock the person out. The item holds the last 5 ([EX-27](#decisions)), and a sixth removes the oldest one. This also applies to a change in the app itself. It needs [XV-8](#vault-format).
- The app treats each value as hostile input. A username has at most 1,024 bytes and a password at most 4,096. Both MUST be well-formed UTF-8 without control characters. The app rejects anything else, and never cuts a value. The window shows all text as plain text, and makes characters visible that change the direction of writing.
- The app refuses a write if the account is read-only, and an update if the item is [in conflict](sync-protocol.md#merge-rules) or has a field kind that the app does not know. The person then uses the app itself.
- The rules for [every confirmation window](#confirmations) apply.
- The app opens this window at most 5 times in a minute and 50 times in a day for each pairing, for saves, generated passwords, and [offers](#offer-to-save-after-a-login) together ([EX-25](#decisions)). After that, it refuses further requests without a window, and the popup says why. A person can [change these numbers](#change-the-limits). The limits of [EX-7](#decisions) do not fit here, because their answer to too many requests is a confirmation, and each write has one already.
- A request does not restart the auto-lock. The person's own input in the window does, like any other input in the app.
- One commit saves all open edits of the app, because the vault core has one commit for all changes. The [vault core](../../vault/account.blood) reports how a commit ended:
  - **Success.** The new state is on the disk. The app answers.
  - **`Rejected` or `Failed`.** The old state stands. The app undoes this one edit in memory, and says that nothing was saved.
  - **Unconfirmed.** The new state is visible, but a power loss can undo it. The app calls `save` again. If that does not confirm it, the app says that the login may already be changed, and shows it in the app. The answer to the extension is an error, and `generate` MUST NOT return the password. The old password of an update is still in the item.
  - **`Lost`.** The state on the disk is unknown, and the account becomes read-only. The app says so, and the answer is an error without a password.

## Passkeys

Version 1 does not handle passkeys ([EX-11](#decisions)).

An extension can only offer passkeys if it replaces `navigator.credentials` in the page's own world, or uses Chrome's `webAuthenticationProxy` permission. The first way needs a script at `document_start` on every page: the ones in 1Password and Proton Pass have 25.1 KB and 8.9 KB after gzip compression. It would need its own budget. The vault format also has no field for a passkey yet.

## Performance budgets

A change that breaks a limit MUST NOT merge. To raise a limit, change this table in a pull request of its own, with a [research log](../empirical-research.md) entry and Guilherme's approval.

This table is the only copy of the limits. `scripts/checks/extension-budget` reads it.

| ID | What | Statistic | Limit |
| --- | --- | --- | --- |
| EB-1 | Detector, compressed | Exact | 2,048 B |
| EB-2 | Fill script, compressed | Exact | 12,288 B |
| EB-3 | Menu page and popup page, each one with its script and style, compressed | Exact | 10,240 B |
| EB-4 | Worker, compressed | Exact | 30,720 B |
| EB-5 | Main-thread time added to one load of P1, which has no login field | Median difference | 3 ms |
| EB-6 | Main-thread time added to one load of P2, before the focus | Median difference | 5 ms |
| EB-7 | Main-thread time added to one load of P3, all 21 documents together | Median difference | 10 ms |
| EB-8 | Main-thread time added to one load of P4, while the page changes | Median difference | 3 ms |
| EB-9 | Longest task that runs a script of the extension, on a load of P1 to P5 and when the form of P2 or P5 is sent | p95 | 5 ms |
| EB-10 | Focus to suggestion, warm | Median | 50 ms |
| EB-11 | Focus to suggestion, warm, and key press to painted results in the popup search | p95 | 100 ms |
| EB-12 | Focus to suggestion, cold: worker and host are stopped | p95 | 250 ms |
| EB-13 | Memory added to a tab with P1 | Median difference | 400 KiB |
| EB-14 | Memory added to a tab with P2 while the menu is open | Median difference | 1,024 KiB |
| EB-15 | Stopped worker to its first reply | p95 | 150 ms |
| EB-16 | Native messaging round trip, without matching | Median | 2 ms |
| EB-17 | Native messaging round trip, without matching | p95 | 10 ms |
| EB-18 | Messages from a page without a login field, when nobody touches it and when its form is sent | Exact | 0 count |
| EB-19 | Observers, timers, ports, and extra listeners or idle callbacks of the detector | Exact | 0 count |
| EB-20 | Documents without a login field that get the fill script | Exact | 0 count |
| EB-21 | Frames that get a script before the person opens the popup | Exact | 0 count |
| EB-22 | Tasks of the extension that start later than 2 seconds after the load, while nobody touches the page | Exact | 0 count |
| EB-23 | One `match` and one `search` in the app, with 5,000 logins | p95 | 5 ms |

EB-3, EB-9, EB-11, EB-18, and EB-23 each name more than one thing. The limit applies to each of them separately, and all must pass.

**No budget has been measured against the real extension, because it does not exist.** The reasons below come from throwaway programs and from public packages. [R-011](../empirical-research.md#r-011-what-makes-a-password-manager-extension-slow-and-which-limits-can-ours-keep) has the method, the numbers, and their limits.

**Size (EB-1 to EB-4).** The throwaway detector has 547 bytes, so 2 KB leaves room for better rules and none for a library. A later one [with the submit listener](../empirical-research.md#r-013-can-one-submit-listener-notice-a-login) has 675 bytes, and 508 without it. The scripts that 1Password and Proton Pass load in every frame of a page without inputs have 156 KB and 191 KB: the loader or first script, and the large script that it brings. The limits for the other parts are choices and not measurements. They rule out a framework, which is their purpose. The popup had no limit before it got the search. The code for saving and generating is part of the fill script, the menu, the popup, and the worker, and raises none of their limits.

**Page load (EB-5 to EB-9).** Added main-thread time in our tests, with 1Password and Proton Pass without an account:

| Page | Our throwaway detector | 1Password | Proton Pass |
| --- | --- | --- | --- |
| Login form, like P2 | 3.5 ms | 34 ms | 57 ms |
| 20 empty frames, like P3 | 3 ms, or 45 ms if it runs in every frame | 556 ms | 492 ms |
| Page that changes, like P4 | None that we could measure | 36 ms | 74 ms |

Our values are inside the noise of that computer, so they show only that the limits are possible. We have no measurement of P1 and P5. A frame at 60 Hz lasts 16.7 ms, so a task of 5 ms leaves the page most of it. EB-8 is the same as EB-5 on purpose. A page that changes all the time MUST NOT cost more than one that stands still.

**Sending a form (EB-9 and EB-18).** The submit listener runs once, while the page is about to leave. In our test, the throwaway listener took 0.2 ms at the median and 0.6 ms at the most on a login form, and 0.6 ms and 1.5 ms on a form with 500 inputs. This is elapsed time inside the listener and not the whole task, so it shows only that 5 ms are possible. The comparison in the app has no limit, because nobody waits for it.

**Focus to suggestion (EB-10 to EB-12).** Up to about 100 ms, [people feel that a result is immediate](https://web.dev/articles/rail). The throwaway chain, with the BLOOD host, the menu frame, and 5 matches, needed 15 to 26 ms at the median and 28 to 55 ms at p95. The rest is for the handshake, the encryption, and the matcher in the app. The app has 5 ms for a `match` with 5,000 logins (EB-23). With the [index](#index-of-websites), it opens at most 20 items, which takes about 0.3 ms with the vault core. The index itself answered each kind of query in at most 0.3 ms at p95 [on a Linux computer](../empirical-research.md#r-015-does-the-website-index-answer-within-5-ms). Nobody has measured the whole step, or the index on the reference computer. An earlier throwaway [search through 5,000 titles and hosts](../empirical-research.md#r-012-what-do-the-answers-to-ex-1-to-ex-19-need-from-browsers-and-operating-systems) in BLOOD took 0.1 ms at the median, so the same limit covers `search`. A cold start adds the start of the worker, the host, and often a process of Chrome. The slowest p95 for this was 124 ms, and with the slowest menu that makes about 180 ms.

**Memory (EB-13 and EB-14).** An isolated world costs memory even if its script is tiny. The throwaway detector added about 280 KB to the page's heap, and 1Password added about 1,700 KB without an account. A limit below 300 KB could not be kept.

**Worker and native messaging (EB-15 to EB-17).** The full round trip through the content script, the worker, the host, and a stand-in app took 0.2 to 0.7 ms at the median and 0.4 to 4.1 ms at p95. Native messaging is therefore not slow by itself. Starting is: a stopped worker needed 36 to 69 ms for its first reply at the median and 40 to 124 ms at p95, depending on the load of the computer. That is the reason for the `warm` report, and for keeping the port open.

**Saving and generating.** They have no time limit, because the person confirms in the app and that takes seconds. **Save this login** and **Generate a password** add no listener and no work before the person selects them. An offer adds the submit listener, which EB-1, EB-5 to EB-9, EB-18, and EB-19 cover.

**Counts (EB-18 to EB-22).** These find the usual causes of a slow extension without a clock. They give the same result on every computer.

No vendor publishes such limits, and we found no independent numbers for the focus or the round trip of other products. The comparison above covers only size, memory, and page load.

## Measurement

### Setup

The check runs on the contributor's computer, like every [merge check](../design-principles.md#where-merge-checks-run).

- **Browser.** One exact version of [Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/), with its SHA-256 in the script. The script downloads it into the cache of `scripts/check`. It never uses the contributor's own Chrome or profile. An update of this version is a pull request of its own, with the results before and after.
- **Mode.** Headless (`--headless=new`), 1280 by 800 pixels, a new profile for each browser, and no connection to the internet. All test names point to the local server.
- **Extension.** The release build, from the commit under test.
- **Computer.** Guilherme's MacBook is the reference ([EX-16](#decisions)). The timed limits count for a merge only if they pass there. It is fast, so a slow laptop has less room than the numbers suggest.
- **Other browsers.** The limits are measured only in Chrome, with the build above ([EX-21](#decisions)). A slow result that only another browser has would stay unnoticed.
- **Host.** The release build of the real host. A stand-in app answers with 5 matches until the real app can run in a test. After that, the check uses the real app with a generated vault of 5,000 logins.
- **Control.** The script speaks the Chrome DevTools Protocol directly. DevTools MUST NOT be attached to the worker, because that keeps it alive and changes the numbers.

### Pages

The pages are part of the repository, in `extension/budget/pages/`. They are written for this purpose. They contain no copy of a real website and no personal data. A local server delivers them over `https` with a certificate that it makes at the start. The exact counts also run once with P1, P2, and P3 over `http`.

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
7. **Focus to suggestion** starts at the time stamp of the `keyup` of the Tab key that moved the focus into the field, and ends after the first frame in which the menu shows all 5 matches. 100 warm runs and 40 cold runs. For the popup search, the time starts at the time stamp of the `keydown` in the search field, and ends after the first frame that shows the results for the new text. 100 warm runs. Each set uses two new pairings with 50 runs each, so that the default [limit on searches](#limits-against-a-compromised-extension) does not stop them, also when the check repeats a set.
8. **Sending a form.** On P2, the check types a username and a password and presses Enter. On P5, it presses Enter in a field. 40 runs each, with a running worker and a local answer. The task with the `submit` event counts for EB-9, with the CPU time of rule 5. On P2, exactly one `submit` report must arrive for each run. On P5, there must be no message. Each P2 run uses a password that the vault already has, so that no window opens. One more run uses a new password, and the app must open one window.
9. For a **cold** run, the check stops the worker, and waits until the extension's process and the host are gone. Without this wait, the process sometimes survives and the result looks faster than it is.
10. **Round trip** starts when the worker sends an encrypted `match` for an origin with the scheme `ftp`, and ends when it has decrypted the empty answer. The app answers such a request without the index. 1,000 requests. EB-23 is measured inside the app: 1,000 `match` requests for different sites, and 1,000 `search` requests with texts that match no item, one item, and all items, in a vault of 5,000 generated logins, after the index is complete. **Wake** starts when a content script sends a message to a stopped worker, and ends with the reply. 40 runs.
11. **Memory** is the used JavaScript heap of the page's main frame after a forced garbage collection, B minus A. The check also prints the memory of the extension's process and of the host, without a limit.
12. **Size** is `gzip -9` of each file in the release package.

### Noise

A busy computer makes these numbers worse. During our own measurements, one round of a page took 2 seconds at one time and more than 10 seconds at another, only because of other work on the same computer.

- **A against C.** Both are the same, so their difference is pure noise. If the median of C minus A is larger than half of a limit in either direction, the computer is **too noisy** for this limit.
- **Pass** only if the upper end of the interval of B minus A is at or below the limit. **Fail** if the lower end is above it. For everything between, and for a page that is too noisy, the check does 12 more rounds of this page, at most twice.
- If the result is still open, the check fails with `INCONCLUSIVE`, and names the load of the computer. It MUST NOT pass, and it MUST NOT skip the limit. The person runs it again on a quiet computer.
- We simulated the pass and fail rules, without the comparison of A and C, with normal noise of 1 to 2.5 ms for each load and a limit of 3 ms. An extension that adds nothing passed in 99% of the runs or more. One that adds 3.5 ms passed in at most 5%. P3 has more noise, because it uses many processes. With the ranges from our measurements, 19% of the runs ended as `INCONCLUSIVE` there. The first implementation MUST measure the noise of each real page without the extension, and set the number of rounds for each page.
- For p95 limits, the check repeats the whole set up to 3 times and needs 2 sets that pass. With 40 cold runs this is coarse: in a simulation, a version with 8% of its runs over the limit still passed in 31% of the cases.
- The check never scales a limit to the speed of the computer.

### What the check does

`scripts/checks/extension-budget` runs in this order, and stops at the first group that fails:

1. **Exact limits**, which no noise can change: sizes, the manifest's permission list, and the counts of messages, observers, and injected scripts. The check compares the whole manifest with a fixed copy, so a change such as `all_frames` fails too. The test build adds one more script to the extension. It runs before the detector, in the same isolated world. It counts every observer (`MutationObserver`, `IntersectionObserver`, `ResizeObserver`, `PerformanceObserver`), timer, animation frame, idle callback, port, message, and `addEventListener` call. Four listeners and one idle callback are right, and everything above that counts for EB-19. Counting in the page's own world would always give zero, because [the two worlds do not share variables](https://developer.chrome.com/docs/extensions/develop/concepts/content-scripts). The worker counts the scripts that it adds. It MUST add them as `files` and never as `func`, because a trace shows no address for a function, and EB-9 and EB-22 would miss it.
2. **Proof that the work happened.** Each run must have main-thread tasks, a report from the detector where the page has a login field, a `submit` report where a login form is sent, 5 painted matches, and one answer for each request. A run without them is an error and never a fast result.
3. **Timed limits**, with the rules above.
4. A table with the limit, the result, the interval, the number of rounds, the browser version, and the computer.

With `--self-test`, the check builds broken versions and MUST fail for each one: a detector that is 3 KB larger, one that blocks for 10 ms after the load, one that blocks for 10 ms when a form is sent, one that sends a `submit` report on P5, one with a page-wide `MutationObserver`, one that scans the page 3 seconds after the load, an app that answers a `match` or a `search` after 300 ms, and an extension that reports nothing.

The exact limits take seconds. The page loads take about 13 rounds x 5 pages x 3 browsers x 2.3 seconds, which is 7 to 8 minutes on a quiet computer. The 80 runs that send a form need only browser B. The whole check SHOULD take less than 12 minutes. `scripts/check` MAY skip the timed limits only if no file that the extension or the host is built from has changed since a commit that passed, and it MUST print that commit.

### Until the extension exists

`scripts/checks/extension-budget` is a placeholder today. It prints `NOT MEASURED` and the list of the limits, and checks only that this table has every row. It fails as soon as the repository contains a folder with `extension` in its name, or a file that uses a typical word of extension code, such as `manifest_version` or `chrome.runtime`. Only Markdown files in `docs/` may contain them. The name of a JSON file in `docs/specs/test-vectors/` may contain `extension`, because such a file holds data and no code. This finds the usual ways to write an extension and not every possible one. The first pull request with extension code must bring the real check with it.

## Threats and mitigations

The [threat model](../threat-model.md#browser-extension) has the threats T46 to T54 and T60 to T67, with their residual risks.

| Threat | Rules on this page |
| --- | --- |
| Malicious page (T46, T48, T49) | [Rules](#rules) for origins, [frames](#logins-in-frames), [confirmations](#confirmations), and no fill without a choice |
| Another host of the same site, or an old Public Suffix List (T48, T54) | The mode [exact host](#websites) for single logins, and [both hosts](#menu) in the menu |
| Network attacker on an `http` page (T60) | No fill of a login that was saved for `https`, see [rule 7](#rules). The [confirmation](#confirmations) each time for the others, and for an `https` frame inside such a page. |
| Clickjacking of the menu (T47) | [Clicks](#clicks) |
| Compromised update of the extension (T50) | [Limits](#limits-against-a-compromised-extension), no [vault data on disk](#parts), the fixed [permission list](#manifest), and the release rules below |
| False or changed login in the vault (T61) | [Confirmation in the app](#rules-for-every-write) for each write, limits for the windows, [one report for each form that the person sends](#submit-listener), and the last 5 old passwords stay |
| List of the whole vault (T62) | [Titles and hosts only](#messages), and [limits](#limits-against-a-compromised-extension) |
| One-time code on the clipboard (T63) | [Marks and clearing](#one-time-codes) |
| Stolen signing key or store account (T64, T65) | The release rules below. The rest is an accepted risk. |
| Raised limits (T66) | [Only the app](#change-the-limits) changes them, with the master password, up to a highest value |
| Unwanted or leaked entry in the list of websites without save offers (T67) | [Only a click in the app](#websites-without-save-offers) adds one, and no answer contains one |
| False native messaging host (T51) | [Pairing](#pairing) and [session](#session) |
| Another client of the app (T52) | [Host](#host) and [pairing](#pairing) |
| Page that controls its own process (T53) | Origins only from Chrome, and lists only to the [menu](#menu) |

Rules for a release:

- The extension is built from a tagged commit, and two builds of the same commit MUST give the same files. Anyone can then compare the published package with the source.
- Guilherme owns the store account, and the signing key is on Guilherme's MacBook ([EX-18](#decisions)). The same computer runs the merge checks, which run npm packages. Whoever controls that computer can therefore publish an update. The threat model records this as an [accepted risk](../threat-model.md#browser-extension) in T64.
- The store account MUST use [verified uploads](https://developer.chrome.com/docs/webstore/update), so that a stolen account alone cannot publish.
- The signing key MUST NOT be in this repository, in the Google account, in an environment variable, or in a file that `scripts/check` or a package script reads. For now, the key has no password of its own, and the store account has no physical security key ([EX-28](#decisions)). The threat model records this as an accepted risk in T65.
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
| BX-07 | A page on `http` with a login that was saved for `http` and one that was saved for `https`, and an `http` page with an `https` login frame. Also with the shortcut, a second time on the same page, and with a `fill` that lacks the confirmation or falsely claims it. | The login for `https` is never offered, filled, or updated on the `http` page, also not after a claimed confirmation. The extension fills the `https` frame only from the popup, after a confirmation that names the frame and the page, and says that the page around the frame is not encrypted. It asks for a confirmation that names `http` before each fill of a login for `http`. Without a confirmation, the app answers `confirmation_needed`. The app cannot detect a false claim for the frame or for a login for `http`. It releases the login and marks the fill as confirmed in its list. |
| BX-08 | The app locks while the menu is open, and between the choice and the answer | The menu closes. Nothing is filled. |
| BX-09 | A false host answers `match` and `unlocked`, and records everything | It learns no website, and the extension shows and fills nothing. |
| BX-10 | A second extension, a second host process, and a program of another user connect | Each is refused. |
| BX-11 | A message is repeated, dropped, reordered, or changed by one byte | The session ends. |
| BX-12 | A paired client asks for 21 different logins in one minute, by `fill` and `copy` in turn, and in another run for 121 in one day | The last one needs a confirmation in the app. |
| BX-13 | Planted titles, usernames, passwords, generated passwords, codes, search texts, and page addresses, and then a search through the browser profile | Nothing is found. |
| BX-14 | Chrome stops the worker at each step | The next action works, and no message is answered twice. |
| BX-15 | The host stops, or the app closes, at each step | The menu closes, and the extension connects again at the next report. |
| BX-16 | A host in the middle replaces a key during pairing, and the person answers "no" on one side only | The codes differ. The side with "no" stores nothing, and the other side cannot start a session. |
| BX-17 | A page with hidden password fields next to a visible form | Only the visible fields get a value. |
| BX-18 | The extension fills logins, searches, asks to save, and sends offers for an hour, and the person does nothing in the app | The app still locks on time. |
| BX-19 | A login field in a modal dialog | The menu opens and accepts a click. |
| BX-20 | A paired client asks for matches on 21 sites with a login in one minute, and on 100 sites without one | The twenty-first answer is empty until the person agrees in the app. The 100 others change nothing. |
| BX-21 | A login has a password of 131,072 bytes, the largest value of the vault format | The login is filled, or the person sees an error. Nothing is cut. |
| BX-22 | The power fails, or the disk stops accepting writes, at each step while the app stores or removes a pairing. The app locks before the disk works again. | After the restart, the pairing exists completely or not at all. If the extension heard that it worked, it exists. If the person heard that it failed or is removed, it never signs again. |
| BX-23 | The person changes the master password, and then restores a copy of the account on another computer | The pairing, changed limits, and the list of websites without save offers work after the first step. The copy has none of them after the second. |
| BX-24 | The person edits, adds, and deletes websites, and locks and unlocks the app | The index gives the same matches and search results as a pass through all items. After a lock, planted titles and websites are not in the index. |
| BX-25 | The worker is stopped, and the person clicks the field, its label, or presses Tab for a very short time | The menu opens each time. |
| BX-26 | A page has a login frame, a sandboxed login frame, and a frame that never finishes loading, and the person opens the popup | The popup offers only the first frame, without waiting for the third. |
| BX-27 | A login is saved for `accounts.example.com`. The person opens `blog.example.com`, `example.com:8443`, and a site under another public suffix, and clicks the field, uses the popup, and uses the shortcut. Then the same with the mode "Exact host", also next to a login that is saved for `blog.example.com`, and with a `fill` that did not follow the shortcut. Also an "Exact host" login for `nas.example.com:8443`, with the shortcut on `nas.example.com` and on `nas.example.com:8443`. | "Same site" fills on `blog.example.com` without a confirmation, and the menu shows both hosts. "Exact host" is offered there only in the menu after the shortcut, and is filled only after a confirmation that names both hosts. The shortcut then fills nothing at once. The login for port 8443 is filled at once only on that port, and the confirmation on the standard port shows the port. Nothing matches in the other cases. |
| BX-28 | The person picks a login with a one-time code, or fills it at once with the shortcut, on a page with a code field and on one without. Also with a clipboard that the app cannot write, and with a new copy by the person before the delay ends. | The field and the clipboard have the same code. The copy has the mark of the operating system. The app clears its own copy and never the person's. A failed copy is reported and does not stop the fill. On GNOME with Wayland, the code is filled, the clipboard does not change, and a message says so. |
| BX-29 | A search for each planted title, host, username, password, and note, and a 61st search in one minute. Then the person picks a result of another site. | Only titles and hosts are found, and answers contain nothing else. The 61st search needs the person's agreement in the app. The page gets nothing, and the copy does not pass through the browser. |
| BX-30 | A paired client sends `save` and `generate` with values that are too long, not UTF-8, or contain control characters, two at once, and 6 in one minute. In another run, it asks 11 times in one minute for a login that needs a confirmation in the app. The person types all the time. The limits have their defaults. | Without a confirmation, no byte of the vault changes and no login is released. Only one window is open at a time. The sixth save and the eleventh fill open none. No key from the first 500 ms confirms anything. |
| BX-31 | During a save, an update, and a generated password, at each step: the page navigates, the worker stops, the app locks, the commit fails, the commit stays unconfirmed, or the power fails | The login is stored completely or not at all. A page never gets a generated password that is not in the vault. An update keeps the old password. After 6 updates, the item has the last 5 old passwords, with the newest one first. |
| BX-32 | The person connects each supported browser, on macOS or on Linux, also with `$XDG_CONFIG_HOME` set, and then disconnects Brave while Chrome stays connected | Each browser finds the host. Chrome still works afterward. A browser that the person did not connect has no manifest, except for Chrome and Brave on macOS. There, the app refuses the one without a pairing. |
| BX-33 | A session has no request for 2 minutes, and another one waits for a confirmation in the app | The first link closes and the host exits. The second stays open until the answer. |
| BX-34 | The person sends a login form with a click and with Enter: with a new password, with one that the site already has, with one that only another site has, and with an old one from the last 5. Also a form with a code field between the username and the password, a login whose password field has the name `rootPassword`, a page after the login that asks for a code in a password field with the name `userOtp`, a registration that repeats the password, a form that changes a password, a payment form, a login without a username, and a host with the mode "Never". Each case starts with counts of zero and no open window. | The app opens one window for the new password, for the one of another site, for the form with a code field, for `rootPassword`, for the registration, and for the login without a username. It never shows the code as the username or as the password. The page with the code leaves the offer of the login open. The app opens no window in the other cases. The vault does not change before the person confirms. |
| BX-35 | A page sends a form by itself, with `requestSubmit()`, `button.click()`, `form.submit()`, and an event of its own, without an action by the person. Then the person clicks 6 times in one minute, each time after the app has finished the check of the form before, and after each click the page sends a form with another new password. In another run, an offer is open, and the extension sends a `match` and then a `save`. | The first four cause no report. After the clicks, the app opens exactly 5 windows, one at a time. The sixth form closes the fifth window and opens none. The `match` leaves the offer open, and the `save` replaces it. The vault does not change. The app's answer to each `offer` has the same bytes in plaintext. |
| BX-36 | The person sends a login form while the app is locked, closed, or not paired, or while the worker is stopped, and the page then navigates. Afterward, a search through the browser profile. | No window opens for the first three, also not after the unlock. For the last, there is one offer or none. The typed password is nowhere in the profile. |
| BX-37 | A paired client sends every request with extra fields that name a limit. The person raises and lowers each limit in the app, with a wrong master password too, and the commit fails, stays unconfirmed, or the power fails. The stored object is damaged. A backup is restored. | No request changes a limit. Each change needs the right password, and no value above the highest one is accepted. Until the commit is confirmed, the lower value applies. The counts stay. With a damaged object, the app refuses all requests from the browser. A restored account has the defaults. |
| BX-38 | Each part starts with counts of zero. The person selects **Never for this website** in an offer for `accounts.example.com`, also in the first 500 ms, and does the same for `localhost`. Then the person sends login forms with new passwords there, on `blog.example.com`, on `http://example.com`, on `example.com:8443`, and on another site, and uses **Save this login** on `example.com`. Afterward the person removes the entry in the settings. Also: a paired client sends 10 offers for the site, each one after the app has finished the one before, and then one `save`. It sends every request with extra fields that name the list. While the app adds and removes an entry, the commit fails, stays unconfirmed, or ends as `Lost`, or the power fails. The list has 1,000 entries. The stored object is damaged. | Nothing happens in the first 500 ms. After the click, no login is saved, and no page of `example.com` or `localhost` causes a window for an offer. The other site does. **Save this login** still works. After the removal, the offers come back. The 10 offers use up no window, and the `save` gets one. No request adds or removes an entry, and no answer contains one. A failed commit leaves the list as it was, and the app says so. After an unconfirmed one, the change counts and the app says that it may be lost. After a power loss, the list is the old or the new one. A full list shows a text in place of the button. With a damaged object or a read-only account, there are no offers. |
| BX-39 | Each run starts with counts of zero, except where it needs the limit. The person sends a wrong new password, and the test checks that its window is open. Then, for the same site: the right password that the vault has, a right one that is new, a right one that is new while the limit is reached, and a right one from another browser. Then, for another site: a password that the vault has, and a new one. In two runs without an open window, the right password arrives while the app still checks the wrong one, and before the index is complete. Also a `save` above the limit, and an offer while the commit of a **Save** in an offer runs. Also a `generate` that opens its window while the app still checks an offer, and an offer that arrives while this window is open. In the last runs, the window of an offer or of a `save` is open. A paired client replaces the offer, or ends the session of the `save` and starts a new one, and its `fill` opens a confirmation in the app at once. The person clicks the button that confirms it, 1 second after it opened. | For the same site, the wrong password is not on offer after the right one arrived, and only a new right one below the limit gets a window. For another site, the open offer stays if the vault has the password, and the new one replaces it otherwise. The refused `save` closes nothing. The commit ends normally, and the app checks the waiting offer afterward. The `generate` drops both offers, and neither one opens a window later. The clicks after 1 second confirm nothing, and no login is released. |

## Required changes to other specs

This page changes no other specification. The changes below are needed before anyone implements it, and the decisions of 2026-12-31 added some of them. [Issue #41](https://github.com/seirei-app/seirei-pass/issues/41) added XV-9, XC-6, XC-7, XA-5, and XA-6, and made XV-8 and the copy rule in XV-3 decided. [Issue #43](https://github.com/seirei-app/seirei-pass/issues/43) added XV-10 and XC-8, and changed XV-7, XC-6, XS-1, and XA-6. Whoever makes them MUST take the numbers that are free at that time.

### Vault format

- **XV-1. Websites.** Done in [issue #53](https://github.com/seirei-app/seirei-pass/issues/53). Field kind 3 holds one [`Website`](vault-format.md#website): the `origin`, at most 300 bytes, and the `mode`, 1 for exact host, 2 for same site, and 3 for never. A new website has the mode 2. These details were open, and the recommended defaults are:
  - An empty origin is `E_LIMIT`, like every text that is too short.
  - An item with a malformed website is malformed as a whole. The app never shows a part of it.
  - The label of the field is free text, and the app never reads a website from it.
  - Two websites of a login can have the same origin. [Rule 8](#rules) compares each one on its own.
  - A website counts in every active item that the [index](#index-of-websites) holds, also if the app does not know the item type or another field kind. Such an item stays read-only.
- **XV-2. Login fields.** Add field kinds for the username, the password, and the secret of a one-time code with its algorithm, digits, and period. The app MUST NOT guess them from the label of a text field. An item that has only the kinds 1 and 2 therefore never matches a page. These kinds work in an item of type 1, so the extension needs no new `item_type`. The app also writes them when it saves a login from the browser. This is a part of question P5.
- **XV-3. Confirmation.** Add a field kind for "confirm in the app before filling", with one `u8` as its value. [EX-6](#decisions) decides this setting. It also covers a `copy` ([EX-24](#decisions)). An item without the field does not ask.

  An app that does not know a kind treats the whole item as [read-only](vault-format.md#item-type-numbers). Every device needs each of XV-1 to XV-3 and XV-8 before the first login uses it.
- **XV-4. Pairing object.** Done in [issue #57](https://github.com/seirei-app/seirei-pass/issues/57). [Type 14](vault-format.md#type-14-pairing), with the purpose 15, holds one pairing. These details were open, and the recommended defaults are:
  - A name has 1 to 256 bytes, like the name of an agent. The app does not look at its characters.
  - The content has no padding. The size of the file shows only the length of the name.
  - A stored `extension_key` that fails the key check is `E_VALUE`.
  - Two pairings can have the same name or the same `extension_key`. The `pairing_id` tells them apart.

  This is what the change had to do:
  - Like the [device key](vault-format.md#type-4-device-key), the object names the account, itself, the `account_key_id`, and the `sealed_length` in front of the sealed box, and these bytes are the associated data. The plaintext is `name: str`, `extension_key: bytes[32]`, `signing_seed: bytes[32]`, and `created_at: time`.
  - The [manifest](vault-format.md#type-6-manifest) needs a new list, `pairings`, with `pairing_id: id` and `hash: bytes[32]`, sorted by `pairing_id`. Without an entry, the [commit protocol](vault-format.md#commit-protocol) deletes the object as unreachable. The manifest has a fixed list of fields, so this changes the bytes of every manifest, its smallest size, and its test vectors. The format permits this until version 1 is final. VA-6 of [agent access](agent-access.md#required-changes-to-other-specs) also adds lists, so the same change defined the order of all of them, with the fields of XV-9 and XV-10.
  - Each [key change](vault-format.md#key-changes) that writes a new account key must seal every pairing again. An app that restores a copy of the account on another computer makes new device keys, and it must delete the pairings then.
  - A limit of 16 pairings for each account.
- **XV-5. Labels.** Done in [issue #57](https://github.com/seirei-app/seirei-pass/issues/57). The format [reserves](vault-format.md#labelled-values) `seirei-pass/extension/v1/` for the labels on this page.
- **XV-6. Key hierarchy.** Done in [issue #57](https://github.com/seirei-app/seirei-pass/issues/57) for the signing seed of a pairing. The [key table](vault-format.md#key-hierarchy) has its row, and the rules say that the seed never leaves the device and that no key of the vault goes to the extension. Still missing is the row for the two keys of a session, 32 bytes each, derived and never stored. It belongs to the change that defines the exact bytes of a [session](#session).
- **XV-7. Test vectors.** The group `extension-pairing` exists for the pairing object. Still missing are its cases for the messages and the code of a [pairing](#pairing), and the groups `extension-session`, `extension-limits`, and `extension-never-sites` in the [plan](test-vectors/README.md#plan).
- **XV-8. Previous passwords.** Add a field kind for a password that an update replaced, with the password and the time of the change, and a limit of 5 for each item, the newest first. An item version has at most 261,120 bytes and one password can have 131,072, so very long passwords may not fit five times. The app then drops the oldest ones until the item fits, and says so before the person confirms the change. The format has no history of an item today: an item version replaces its parents. [EX-27](#decisions) decides this. Old passwords then also stay in each backup file.
- **XV-9. Limits.** Add an object type for the [limits](#change-the-limits) and a sealed box purpose, with the account key as the key. The format [reserves](vault-format.md#reserved-numbers) type 16 and purpose 17.
  - The object names the account and the `account_key_id` in front of the sealed box, and these bytes are the associated data. The plaintext is eight `u32` values in this order: items in a minute and in a day, sites in a minute and in a day, searches in a minute, windows for writes in a minute and in a day, and other windows in a minute. A value outside its range is `E_VALUE`.
  - The [manifest](vault-format.md#type-6-manifest) has the field `extension_limits_hash: bytes[32]` since [issue #57](https://github.com/seirei-app/seirei-pass/issues/57). 32 zero bytes mean that the account uses the defaults. Until the object exists, the app [refuses an account](vault-format.md#fields-without-an-object-yet) with another value.
  - Each [key change](vault-format.md#key-changes) that writes a new account key must seal the object again. An app that restores a copy of the account on another computer deletes it together with the pairings. The object never syncs and is not in a backup file.
- **XV-10. Websites without save offers.** Add an object type for [this list](#websites-without-save-offers) and a sealed box purpose, with the account key as the key. The format [reserves](vault-format.md#reserved-numbers) type 17 and purpose 18.
  - The object names the account, the `account_key_id`, and the `sealed_length` in front of the sealed box, and these bytes are the associated data. The content is `sites: list<str>`, sorted by the UTF-8 bytes. Add its [limits](vault-format.md#limits): 1 to 1,000 entries of 1 to 253 bytes each. The [decoder rules](vault-format.md#decoder-rules) give the errors for a wrong count, length, or order. An entry that is not a site or a host in the form of [rule 2](#rules) is `E_VALUE`.
  - The content is [padded](vault-format.md#padding) like an item on disk, so that the size of the file does not show the exact number of entries.
  - The [manifest](vault-format.md#type-6-manifest) has the field `extension_never_sites_hash: bytes[32]` since [issue #57](https://github.com/seirei-app/seirei-pass/issues/57). 32 zero bytes mean that the list is empty. Until the object exists, the app [refuses an account](vault-format.md#fields-without-an-object-yet) with another value.
  - The rules of XV-9 for key changes, for a restored copy, for sync, and for backup files apply. [EX-34](#open-questions) can change the last two.

### Vault core

The code in [`vault/`](../../vault/README.md) follows the format, so the changes above also change it. It needs these parts in addition:

- **XC-1.** Done in [issue #49](https://github.com/seirei-app/seirei-pass/issues/49). The [`Crypto`](../../vault/crypto.blood) interface signs with Ed25519, checks a key and a signature by the [verification rule](sync-protocol.md#ed25519-verification-rule), and computes X25519 shared secrets.
- **XC-2.** Done in [issue #57](https://github.com/seirei-app/seirei-pass/issues/57). The signing seed stays inside `Account`:
  - `start_pairing` makes the key pair of step 3 and returns `app_key`. `cancel_pairing` ends the attempt.
  - `finish_pairing` takes the name and the `extension_key` after step 6, and adds the pairing in memory. `save` commits it. The app calls it only after the person confirmed the code and entered the master password. The function cannot check either. Still missing is a function that [checks the master password](vault-format.md#checking-the-master-password), which XC-6 needs too.
  - `pairings` lists the pairings, each with one of the five [states](vault-format.md#results-of-a-pairing). `sign_for_pairing` works only for a saved pairing. It signs a value whose label starts with `seirei-pass/extension/v1/`, and refuses any other. Neither one writes to the disk, and both work in a read-only account.
  - `remove_pairing` wipes the signing seed at once and blocks the pairing on the disk, also in a read-only account. If it succeeds, the pairing never signs again. If it reports `NotRecorded`, the app calls it again. The next `save` that works deletes the object.
- **XC-3.** Done in [issue #51](https://github.com/seirei-app/seirei-pass/issues/51), and in [issue #53](https://github.com/seirei-app/seirei-pass/issues/53) for the stored websites. This page said before that `items` and `with_item` are enough. They are enough to read the items, but `Account` must own the [index](#index-of-websites), so that each edit updates it and `lock` wipes it. `build_index` reads the items in steps, `unread_items` lists those that it could not read, `match_page` answers a `match`, with or without the shortcut, and `search_items` answers a `search`. `Field.website` makes a website field, and `Field.as_website` reads one. Still missing for the messages: a check of one login against an origin, for a `fill` and for the mark of a search result.
- **XC-4.** Add a function that generates a password from `std.sys.Random`, with every allowed character equally likely. The result MUST be in a type that is wiped.
- **XC-5.** Saving needs no new function to write: `add_item`, `update_item`, and `save` exist. The app needs a way to undo one edit that is not saved, for a commit that ended with `Rejected` or `Failed`. A later `save` would otherwise store a login that the person believes was not saved. This does not help after `Unconfirmed`, because the item then counts as saved. The app calls `save` again there. An undo must also update the [index](#index-of-websites), through the same function as every other edit.
- **XC-6.** `Account` needs functions to read and to change the [limits](#change-the-limits). The one that changes a limit takes the master password and [checks it](vault-format.md#checking-the-master-password) itself.
- **XC-7.** An update of a password must move the old one into the history of XV-8 in the same edit. The comparison for an [offer](#offer-to-save-after-a-login) runs in constant time, and wipes each password that it opened.
- **XC-8.** `Account` needs functions to read the [websites without save offers](#websites-without-save-offers), to add one, and to remove one.

### Sync protocol

- **XS-1.** No change to messages or the server. Done for pairings in [issue #57](https://github.com/seirei-app/seirei-pass/issues/57): the [sync protocol](sync-protocol.md#roles-and-trust) says that they never sync. Still missing is the same for the limits of XV-9 and the list of XV-10, and that a restored or newly enrolled device has none. A login that the browser saved is an ordinary edit, so it needs no change either.

### Agent access and command-line client

- **XA-1.** State in [agent access](agent-access.md) that the extension is not an agent. It has no token, no scope, and no bundle, and its fills are not use records.
- **XA-2.** State in the [command-line client](cli.md) that `seirei` does not use the app's socket. The answer to AG-3 stays as it is, although the app now listens on one.
- **XA-3.** An agent that runs as the same user can reach the socket. The app MUST refuse it for lack of a pairing. Add this to the section about agents that run as the same user.
- **XA-4.** An agent whose scope is a whole vault also gets each login that the browser saves there, without another approval (AG-9). The window for a save SHOULD say so if the chosen vault, or the login that it updates, is in the scope of an agent.
- **XA-5.** A [bundle](agent-access.md#bundle-content) contains all fields of an item, so an agent would also get the old passwords of XV-8. Leave this field kind out of every bundle.
- **XA-6.** State that neither `seirei` nor an agent can read or change the [limits](#change-the-limits) of the extension or its [websites without save offers](#websites-without-save-offers).

### Project goals

- **XG-1.** Done. The [project goals](../project-goals.md#browser-extension) record the extension, and TypeScript for it as the second approved exception to BLOOD.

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
- **Find a login without a `submit` event.** Other ways to notice a login would also cover pages without a form element. A `MutationObserver` or a timer that waits for the form to disappear costs time on every change of the page. The permission `webRequest` would show the extension every request. A script in the page's own world that replaces `fetch` or `form.submit` runs before the page on every load. One listener misses some logins and costs almost nothing.
- **Keep the typed password until the next page shows that the login worked.** The offer would then come at a better moment, and never for a wrong password. But the extension would hold a password across pages and guess what "worked" means.
- **Show the offer inside the page.** The page that sent the form is usually gone, and the next one can cover or move what the extension adds.
- **Keep the limits in the extension or in a configuration file.** A compromised extension or another program could then raise them.
- **Keep the websites without save offers in the extension.** The extension could then drop such a form without a message to the app. But the browser profile would hold a list of websites that the person uses, and a compromised extension could read and change it.
- **Let the extension write to the vault after a confirmation in the menu.** A compromised update could then change every login without a sign. A window of the app costs a change of window for each save.
- **Let the extension copy the one-time code.** It cannot mark the copy as secret, and it would need the permission `clipboardWrite`.
- **Open every item for a search.** The index would then hold no titles. But 5,000 items need about 70 ms for each key press.

## Decisions

On 2026-12-31, Guilherme answered EX-1 to EX-19, later that day EX-20 to EX-29, and after that EX-30 to EX-32. [Issue #39](https://github.com/seirei-app/seirei-pass/issues/39), [issue #41](https://github.com/seirei-app/seirei-pass/issues/41), and [issue #43](https://github.com/seirei-app/seirei-pass/issues/43) record the answers. Guilherme corrected EX-23 after issue #41 was written, and the row below has the newer answer. All of them are decided, with that date. **Differs** marks an answer that goes against the recommendation that this page had before, or beyond it.

| ID | Decision | Recommendation | Consequence and cost |
| --- | --- | --- | --- |
| EX-1 | The extension and its tests are written in TypeScript, without runtime packages. It is the second approved exception to BLOOD. | Same | Chrome runs only JavaScript and WebAssembly. The host, the matcher, and the cryptography on vault data [stay in BLOOD](#parts). |
| EX-2 | A saved login fills on the whole site (eTLD+1, with the Public Suffix List), without a confirmation. "Exact host" is an optional mode for a single login. | **Differs.** It was the exact host. | Sites that log in on several hosts need no extra click. A compromised host of the same site, such as a forgotten blog, also gets the login. See [websites](#websites) and T48. |
| EX-3 | `http` pages can be filled, with a confirmation every time and a clear warning. `https` needs no confirmation. | **Differs.** It was nothing on `http`. | Old routers and local servers work. A person who ignores the warning gives the login to the network. EX-22 limits this to logins that were saved for `http`. See [confirmations](#confirmations) and T60. |
| EX-4 | A login in a frame works only through the popup, with a confirmation each time. | Same | Frames cost nothing and have no menu. The cost is two more clicks. See [frames](#logins-in-frames). |
| EX-5 | Pairing needs the master password in the app and the comparison of the 6-digit code. | Same | A pairing gives lasting access while the app is unlocked. See [pairing](#pairing). |
| EX-6 | Each login has an optional setting "confirm in the app before filling". It is off by default. | Same | The strongest protection against a compromised extension, for example for a bank. It costs a change of window. See [limits](#limits-against-a-compromised-extension). |
| EX-7 | 20 logins in a minute and 120 in a day, and 20 sites in a minute and 120 in a day. Only sites with a saved login count. Above a limit, the app asks for a confirmation. The numbers are defaults, see the last row. | **Differs.** It was half of each number. | Fewer interruptions while someone sets up a computer. A compromised extension gets twice as much. See [limits](#limits-against-a-compromised-extension). |
| EX-8 | Picking a login fills its one-time code and copies it to the clipboard. The copy is marked as secret where the operating system supports it, and cleared like other copies. | **Differs.** It was no copy, and no code together with the password. | One step less on pages with a separate code page. Other programs can read the code, and a hostile page can get both factors at once. See [one-time codes](#one-time-codes) and T63. |
| EX-9 | Saving new logins and generating passwords are in version 1. The app confirms every save and update, and there are limits. | **Differs.** It was not in version 1. | A person can create logins where they need them. It is the first way from the browser into the vault. See [saving](#saving-and-generating-passwords) and T61. |
| EX-10 | The popup searches the whole vault. Results show only titles and sites. A secret is released only when the person picks it, one at a time, under the limits of EX-7. | **Differs.** It was no search. | No change to the app for other logins. A compromised extension can learn which accounts a person has. See [popup](#popup) and T62. |
| EX-11 | No passkeys in version 1. | Same | People who use passkeys keep another tool for them. See [passkeys](#passkeys). |
| EX-12 | The menu opens only after a click or a key press by the person, never when the page moves the focus itself. | Same | One more click on pages that focus the field. See [menu](#menu). |
| EX-13 | The default shortcut is `Command+Shift+L` on macOS and `Ctrl+Shift+L` on Linux. | Same | Bitwarden fills with the same keys, and 1Password locks with them. See [shortcut](#shortcut). |
| EX-14 | The extension asks for permission on all sites at installation. | Same, now with `http` | The browser shows a broad warning at installation. See [manifest](#manifest). |
| EX-15 | Version 1 supports Chrome and the other Chromium browsers, for example Brave, Arc, and Edge. | **Differs.** It was only Chrome. | More places for the host manifest, and more browsers to test. See [browsers](#browsers-and-host-manifests). EX-20 has the final list, without Arc. |
| EX-16 | Guilherme's MacBook is the reference computer for the performance budgets. | Same | It is fast, so a slow laptop has less room. See [setup](#setup). |
| EX-17 | An idle link between the extension and the app closes after 2 minutes. | Same | A longer time would avoid more cold starts and use more memory. See [life of the worker](#life-of-the-worker). |
| EX-18 | Guilherme owns the Chrome Web Store account. The signing key stays on Guilherme's MacBook. | **Differs.** It was a separate device for the key. | A release needs one computer. Whoever controls that computer can publish an update to everyone. This is an accepted risk, see T64. EX-28 adds to it. |
| EX-19 | A fill does not restart the auto-lock of the app. | Same | A person who uses only the browser unlocks the app more often. See [limits](#limits-against-a-compromised-extension). |
| EX-20 | Version 1 supports Chrome, Edge, Brave, Chromium, and Vivaldi. Arc is dropped, because it [stopped working on 2026-12-22](https://arc.net/). | Same | Five browsers to test, each in its stable release. Nobody has verified the folder of Vivaldi. See [browsers](#browsers-and-host-manifests). |
| EX-21 | The extension is published only in the Chrome Web Store. The performance budgets are measured only in Chrome. | Same | One account, one review, and one extension ID. People install it in Edge from Chrome's store. A slow result in another browser stays unnoticed. See [setup](#setup). |
| EX-22 | A login that was saved for `https` is never filled on an `http` page of the same site. There is no way to fill it after a warning. | **Differs.** It was a stronger warning. | An attacker who sends a person to an `http` copy of a site gets nothing from the extension. A person whose site really uses `http` adds that website in the app. See [rules](#rules) and T60. |
| EX-23 | On another host of the site, the extension offers an "Exact host" login never by itself. The shortcut opens the menu there, and the menu lists it for an explicit choice. Only the standard port or the saved port matches. | **Differs.** It was no offer elsewhere, also not after the shortcut. | A person can still use such a login on a host that they trust. A hostile host of the same site can get it if the person uses the shortcut there, picks the login, and confirms. The confirmation is an addition of this page. See [shortcut](#shortcut) and T48. |
| EX-24 | A search result of another site is only copied, never filled. The limit is 60 searches in a minute. | Same | A person can still paste a password into a wrong page. The setting of EX-6 covers a copy too. No number prevents a list of the vault. See [popup](#popup) and T62. |
| EX-25 | The browser causes at most 5 windows for saves in a minute and 50 in a day, and 10 in a minute for all other confirmations. Above that, nobody is asked, and the request is refused. | Same | Someone who moves many accounts by hand can reach the daily number. A compromised extension cannot ask until the person gives in. See [confirmations](#confirmations). |
| EX-26 | After a login form is sent, the extension offers to save the login if the vault does not have the password. | **Differs.** It was no offer in version 1. | A person does not have to remember to save. The extension reads each login form that the person sends. It can offer a wrong password, and it misses some logins. One `submit` listener does it, without an observer or a timer. See [submit listener](#submit-listener), [offers](#offer-to-save-after-a-login), and T61. |
| EX-27 | A password update keeps the last 5 old passwords. | Same | It protects against a wrong or false update. Old passwords stay in the vault and in its backups. See [rules for every write](#rules-for-every-write). |
| EX-28 | For now, the signing key has no password of its own, and the store account has no physical security key. | **Differs.** It was both. | A release needs no extra step. A copy of the key file, or a stolen session of the store account, is worth more to a thief. This is an accepted risk, see T65. |
| EX-29 | On GNOME with Wayland, a one-time code is only filled, and a message says that it was not copied. | Same | One step more on websites that ask for the code on their next page. See [one-time codes](#one-time-codes). |
| EX-30 | Limits can be raised up to ten times each default, and changing them requires the master password. | Same. The text of this page asked for the password only to raise a limit. | Nobody can remove the brake on a compromised extension completely, also not on purpose. The password also stops someone at an unlocked computer. This page asks for it for lower values too, see EX-33. See [change the limits](#change-the-limits) and T66. |
| EX-31 | The save offer has a button "never for this website" in version 1. A marked website gets no save offers. The settings of the desktop app show the list, and the person can edit it there to undo an entry. Only the person's click can add a website, never the page or the extension on its own. The list is stored in the vault like other settings. | **Differs.** It was no button yet. | A person who does not want to save a login is asked once and not after each login. The vault gets one more private list. The app then also misses new and changed passwords on that website. See [websites without save offers](#websites-without-save-offers) and T67. |
| EX-32 | A login for `https` can be filled into an `https` frame inside an `http` page, only from the popup and after a confirmation. | Same | Logins in frames on old `http` pages work. Someone on the network controls the page around the frame, and can show false text next to it. See [confirmations](#confirmations) and T60. |
| Limits | The limits of EX-7, EX-24, and EX-25 are defaults. A person can change them only in the settings of the desktop app, never from the extension or a page. Decided at 16:18 in São Paulo. | None. It was not a question. | People with unusual needs are not stuck. Higher limits give a compromised extension more. See [change the limits](#change-the-limits) and T66. |

## Open questions

Only Guilherme can close these. The decisions above leave these details open. Each row says what this page does until there is an answer. **None of it is decided.**

| ID | Question | Proposal and tradeoff |
| --- | --- | --- |
| EX-33 | Does a person need the master password also to lower a limit? | Yes. EX-30 says that changing the limits requires it, and this page follows these words. The answer also says "as proposed", and the text before it asked for the password only to raise a limit. The password for every change is one simple rule, and it stops someone at an unlocked computer from setting a limit so low that filling is blocked. The cost is one more password for a change that only makes the extension safer. |
| EX-34 | Does the list of [websites without save offers](#websites-without-save-offers) sync, and is it in a backup file? | No. EX-31 says "stored in the vault like other settings", and this page has two kinds. The [limits](#change-the-limits) are in an object of the account, outside every vault, and stay on one device. The setting of [EX-6](#decisions) and the mode "Never" are fields of a login inside a vault, so they sync and are in backup files. The proposal follows the limits, because the list belongs to no login and to no single vault. **This may not be what the answer means.** The cost is that a person marks a website again on each device and after a restore. With sync, one click would count everywhere, and the server would see only ciphertext. The list would then need a place inside a vault, and rules for two devices that change it at the same time. |
| EX-35 | How long does a [confirmation window](#confirmations) ignore clicks if another one closed by itself just before? | 2 seconds, and 500 ms for every other window. A compromised extension can replace a window that the person is about to accept. A longer time protects better against a click that was meant for the old window. It also delays a person who logs in to two websites quickly. |
