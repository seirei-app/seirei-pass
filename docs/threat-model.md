# Threat model

This page says what Seirei Pass protects, who it protects against, and where the protection stops. It answers question S1 in the [project goals](project-goals.md#security).

**No app exists yet.** The only code is the [crypto binding](../crypto/README.md), the [vault core](../vault/README.md), and the start of the [sync server](../server/README.md). Every mitigation below describes intent, and a threat counts as mitigated only when the code exists and its checks pass.

Each design element has one of three states:

- **Decided** means that the [project goals](project-goals.md#what-is-decided) or issue [#12](https://github.com/seirei-app/seirei-pass/issues/12) record it.
- **Intended** means that issue [#5](https://github.com/seirei-app/seirei-pass/issues/5), [#6](https://github.com/seirei-app/seirei-pass/issues/6), or [#8](https://github.com/seirei-app/seirei-pass/issues/8) describes it as the planned design. The specifications can still change it.
- **Open** means that nobody has chosen. [Open questions](#open-questions) lists these items.

Two specifications will define the exact bytes and messages: `docs/specs/vault-format.md` and `docs/specs/sync-protocol.md`. For agents, `docs/specs/agent-access.md` does the same. If a specification cannot meet a goal on this page, change this page in the same pull request.

## Scope

This model covers one person who uses the desktop app on one or more devices, with or without the sync server, who can give chosen items to [agents](specs/agent-access.md), and who can fill and save logins with the [browser extension](specs/browser-extension.md) in Chrome and other Chromium browsers. Sharing a vault between people, mobile apps, and a web app are not covered. Each of them adds new adversaries, so update this model before you design one.

## Assets

| Asset | What it is | If an attacker gets it |
| --- | --- | --- |
| Master password | The secret that the person remembers | With the Secret Key and a copy of the encrypted vault, the attacker can read everything. |
| Secret Key | A random value that the first device generates | The attacker can guess master passwords offline against a stolen copy of the vault. |
| Account key | The key that wraps the vault keys | The attacker can unwrap every vault key that it wraps. |
| Vault keys | The keys that wrap the item keys | The attacker can read every item in those vaults, in every copy they hold. |
| Item plaintext | Passwords, notes, and all other item fields, including titles, usernames, and URLs | The person's accounts are exposed. |
| Emergency Kit | A printed PDF with the Secret Key and a space where the person can write the master password | If the master password is written on it, the attacker can open every backup file that they get. If the space is empty, the kit is worth as much as the Secret Key. |
| Backup files | Encrypted copies of the vaults in a folder that the person chose | Nothing readable without both the Secret Key and the master password |
| Metadata | Facts about the data, such as sizes, times, counts, device identifiers, and IP addresses | The attacker learns habits and activity, but not secrets. |
| Account and billing records | On the hosted server only: who the customer is, how they sign in, their plan, and their payments | The attacker learns who uses Seirei Pass, and can link a person to their vaults' metadata. Nothing in these records opens a vault. |
| Device keys | The private key that each device uses to sign operations | The attacker can forge changes as that device until the person revokes it. |
| Agent token | The secret seed of one agent | The attacker can read every item in that agent's scope, in every copy of its bundles that they get. |
| Agent bundles | Sealed copies of the items in one agent's scope | Nothing readable without that agent's token |
| Audit logs | The list of what each agent could read, and the agent's own records of what it used | The attacker learns which items an agent used and when, but no secret value. If the attacker changes the logs, the person changes the wrong passwords after a leak. |
| Extension pairing keys | The two signing keys that a browser profile and the app use to recognize each other | The attacker can ask the unlocked app for logins, one at a time, and for the titles and websites of all items, until the person removes the pairing. They can also ask the app to save false logins, which the person has to confirm. |
| Extension limits | The numbers in the app that say how much the extension may ask for | Raising them lets a compromised extension take more logins in the same time. |
| Websites without save offers | The websites for which the person chose "never" in a save offer | The list can show where the person has an account. A false entry stops the offers for a website, so a new password there can be missing from the vault. |
| Extension signing key | The key that signs each upload to the Chrome Web Store. It is on Guilherme's MacBook, without a password of its own. | Together with the store account, the attacker can publish an update to everyone who uses the extension. |

Item titles and URLs count as plaintext, not as metadata. A list of the sites that a person uses is sensitive.

The integrity and availability of the vault are also assets. Losing every password harms a person as much as leaking them.

## Trust boundaries

Solid arrows carry data in normal use. Dotted arrows show what the app depends on before it runs.

```mermaid
flowchart LR
    person(["Person"])

    subgraph device["Device: trusted only while the OS is not compromised"]
        subgraph app["Unlocked app process"]
            ui["Interface"]
            core["Keys and plaintext in memory"]
        end
        disk[("Local vault: ciphertext")]
        clip["Clipboard"]
        others["Other processes and local users"]
    end

    backups[("Backup folder: ciphertext")]
    kit["Printed Emergency Kit"]

    other["Another enrolled device"]

    subgraph agentside["Agent: trusted with its scope only"]
        cli["seirei"]
        agent["Agent and its child processes"]
    end

    subgraph browser["Chromium browser: trusted for the origin of a page"]
        ext["Extension worker, menu, and popup"]
        page["Web page and content script"]
    end

    subgraph untrusted["Untrusted for confidentiality and integrity"]
        net["Network"]
        server["Sync server and its operator"]
        store[("Hosting provider storage")]
        billing["Billing, hosted server only"]
    end

    subgraph supply["Supply chain"]
        blood["BLOOD toolchain and libraries"]
        npm["npm packages"]
        dev["Contributor's computer"]
    end

    person -->|"master password"| ui
    ui --> core
    core -->|"encrypted items"| disk
    core -->|"encrypted backup files"| backups
    core -->|"Secret Key"| kit
    core -->|"copied secret"| clip
    clip --> others
    core -->|"signed ciphertext"| net
    net --> server
    server --> store
    person -->|"account and payment data"| billing
    billing -->|"plan status"| server
    other -->|"signed ciphertext"| net
    core <-->|"QR code enrollment"| other
    core -->|"agent token, shown once"| agent
    core -->|"sealed bundles, only items in scope"| cli
    server -->|"sealed bundles"| cli
    cli -->|"secrets in scope"| agent
    cli -->|"signed use records"| server
    core -->|"one login for one site, or titles and websites from a search"| ext
    ext -->|"a login to save, after a confirmation in the app"| core
    ext -->|"the field values that the person chose"| page
    page -->|"a username and a password, when the person sends a login form or asks to save"| ext
    blood -.->|"compiles"| app
    dev -.->|"checks"| app
    npm -.->|"runs inside"| server
```

The boundaries have these consequences:

- **App to server.** Only ciphertext, signatures, public keys, and unavoidable metadata cross this boundary. The app treats everything that comes back as hostile input.
- **Person to billing.** Only account and payment data cross this boundary. Vault data never does (decided). A self-hosted server has no billing.
- **App to disk.** Only ciphertext and the parameters needed to unlock it cross this boundary. The app treats the file that it reads back as hostile input too.
- **App to backup folder.** Only encrypted backup files cross this boundary. The folder can be on a cloud drive, so the app treats a file that it reads back as hostile input.
- **App to Emergency Kit.** The Secret Key crosses this boundary in readable form, on purpose. From then on, only the person protects the paper and any copy of the PDF.
- **App to clipboard.** A secret that crosses this boundary is out of the app's control.
- **App to agent.** Only items in the agent's scope cross this boundary, sealed to the agent's key. A vault key never does.
- **`seirei` to agent.** A secret that crosses this boundary is out of the product's control, like one on the clipboard.
- **App to extension.** Only matches, search results with titles and websites, and the login that the person chose cross this boundary. A key of the vault never does. The app believes the browser about the origin of a page, and believes the page about nothing.
- **Extension to app.** A login to save can cross this boundary (decided). The app treats it as hostile input, and changes nothing before the person confirms that change in the app. When the person sends a login form, its username and password cross this boundary once without a separate request (decided). A setting of the app never does: no message changes a limit or the list of websites without save offers.
- **Extension to page.** A value that crosses this boundary is out of the product's control. The page can read it at once, before the person submits the form. On an `http` page, everyone on the network path can read it too.
- **App to operating system.** The app cannot defend itself against the system that runs it.

## Adversaries

| ID | Adversary | Capabilities | In scope |
| --- | --- | --- | --- |
| A1 | Malicious or compromised sync server or hosting provider | Reads, drops, delays, reorders, replays, and changes anything it stores. Serves an old state. Shows different histories to different devices. Records everything forever. The project's own hosted server counts as A1. | Yes |
| A2 | Malicious self-host operator | Everything that A1 can do. Often knows the people who use the server, so metadata reveals more. | Yes, treated as A1 |
| A3 | Network attacker | Reads, blocks, and changes traffic. May hold a certificate that the device trusts. Controls the whole content of every `http` page. | Yes, except for a login that was saved for `http` and that the person fills on an `http` page after the warning |
| A4 | Thief with a locked device | Copies the disk and guesses passwords offline without limit. | Yes |
| A5 | Person at an unlocked device | Uses the app as its owner would. | Only to shorten the exposure |
| A6 | Other local users and their processes | Read shared files and shared system state. Cannot read the owner's private files or memory. | Yes |
| A7 | Malware with the user's full privileges | Reads files, the clipboard, the screen, and keystrokes. May read the app's memory, depending on the operating system. | No, with [limits stated below](#malware-with-the-users-privileges) |
| A8 | Supply chain attacker | Changes an npm package, the BLOOD toolchain or a BLOOD library, or a release file. | Partly |
| A9 | Revoked or stolen device that was once enrolled | Holds every key and item that the device ever had. May cooperate with A1. | Yes, for data written after revocation |
| A10 | Someone with access to the backup folder or the Emergency Kit | Reads, copies, deletes, or replaces backup files. Reads the kit. | Yes, unless they have a backup file, the Secret Key, and the master password |
| A11 | Holder of a stolen agent token | Reads every bundle of that agent that they can get. Signs false use records. May cooperate with A1 or A9. | Yes, for items outside the scope and for versions written after the revocation |
| A12 | Malicious or manipulated agent | Everything that A11 can do, with a valid token. May follow instructions from hostile text that it reads. | Only for items outside its scope. What it does with items in scope is [out of reach](#agents). |
| A13 | Malicious web page, or a malicious script or frame in an honest page | Runs any script in its own origin. Changes, covers, and moves everything in its document. Moves the focus and invites clicks. Cannot read other origins or the extension's own pages. | Yes, except for logins of its own site that the person chooses to fill |
| A14 | Compromised extension, through a bad update or a stolen publisher account | Everything that the extension may do on every `https` and `http` page, with a valid pairing | Only to limit how much it gets, and how fast |

Unaudited cryptography is not an adversary, but it can defeat every defense against one. [Cryptographic implementation risk](#cryptographic-implementation-risk) covers it.

## Security goals

These goals assume that the cryptography is sound and that the device is not compromised.

- **G1. Confidentiality from the server.** A1, A2, and A3 never learn item plaintext, a key, the master password, or the Secret Key.
- **G2. Integrity.** A device accepts an operation only if an enrolled device signed it and nobody changed it.
- **G3. No silent rollback.** While its own stored state is intact, a device never replaces history that it has accepted with an older or different history. T5 and T20 give the exceptions.
- **G4. Fork detection.** If the server shows two devices different histories, the devices detect the fork when they next compare histories.
- **G5. Protection at rest.** Reading a locked vault requires the master password. A copy taken from the server and a backup file also require the Secret Key. Recovery does not go around these secrets (decided). Any other way to unlock a vault is open as S3 and would change this goal.
- **G6. Authentic enrollment.** After the first device of a log, a device joins only when an enrolled device approves that exact device, after the person enters the master password there for that approval.
- **G7. Revocation.** After a device learns of a revocation, the revoked device cannot read anything new that the device writes, even with the server's help.
- **G8. Independence.** Losing the server never stops a person from opening or editing the vault on an enrolled device, or from restoring a backup file.
- **G9. Safe failure.** When a check fails, the app stops that operation, keeps the last good state, and tells the person.
- **G10. Visible device changes.** When a device accepts an operation that adds or revokes a device, and it did not make that change itself, it tells the person. A server can delay or hide the operation, so this goal does not promise when.

- **G11. Agent scope.** An agent, or a thief with its token, cannot read an item outside the agent's scope, even with every file, every message, and the server's help.
- **G12. Agent revocation.** No version that enters the log after an agent's revocation becomes readable for the agent. A local store and a forked log are exceptions, see T39.
- **G13. Known exposure.** A person can see which items an agent was allowed to read, without trusting the agent. A forked log can hide a part of it, as in T6, and only the publishing device knows what a local store held.
- **G14. Site binding.** A web page never receives a login for another site, and never receives one at all without an action by the person in the extension's or the app's own interface. A site is a registrable domain, so all hosts under it count as one. If the person set the login to "exact host", another host of the site receives it only after the shortcut, an explicit choice, and a confirmation that names both hosts. A page on `http` never receives a login that was saved for `https`. It receives one that was saved for `http` only after a warning that the person confirms each time. An `https` frame inside an `http` page counts as a page on `https`, and receives a login only from the popup, after a confirmation that names both. The origin comes from the browser. A compromised browser or extension (A14) can break this.
- **G15. No vault in the browser.** The extension never holds the master password, the Secret Key, or a key of the vault, and it writes no login, title, or website to disk. It receives a password or a code only for one login that the person picked, saves, generates, or sends in a login form. A compromised extension (A14) can collect the titles and websites of all items, see T62.
- **G16. No silent write.** Nothing from the browser changes the vault before the person confirms that one change in the app's own window. This holds against a compromised extension too.

## Non-goals

Seirei Pass does not try to provide these properties:

- **N1.** Protection from malware that runs with the user's privileges while the vault is unlocked, or that waits for the next unlock.
- **N2.** Protection from a compromised operating system, administrator account, firmware, or hardware.
- **N3.** Protection from someone who watches the screen or keyboard, or who forces the person to unlock the vault.
- **N4.** Hiding from the server that an account exists, when it syncs, or roughly how much it stores.
- **N5.** Sync availability. A server can always refuse to serve or can delete its copy.
- **N6.** Taking back data that a device already read. Revocation protects only later data.
- **N7.** Recovery of a forgotten master password, or of a vault without a backup file or an enrolled device.
- **N8.** Control over what an agent does with a secret in its scope, whether the agent is hostile, broken, or the victim of a prompt injection.
- **N9.** A complete record of what an agent used. Only the agent's own client can write it.
- **N10.** Protection of a login from the page that the person fills it into, including a script that an attacker put into that page. With the default "same site", this includes every host of the site.
- **N11.** Hiding from a web page that the extension is installed, or that the person has a login for its site.
- **N12.** Protection of a login from the network that was saved for `http`, after the person confirmed to fill it on an `http` page.

## Threats, mitigations, and residual risks

Every mitigation in these tables is **intended** unless the row says otherwise. None of them exists yet.

### Sync server, hosting provider, and self-host operator

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T1 | The server reads vault data. | The server is zero-knowledge (decided). The app encrypts before it sends, and it never sends a key. | The server sees metadata. See T7. |
| T2 | The server, or a thief of its database, guesses the master password offline. | Two-secret key derivation: Argon2id over the master password, combined with a random Secret Key that the server never receives. Without the Secret Key, a password guess cannot be tested. | None in practice if the Secret Key is random and stays off the server. A leaked Secret Key reduces the protection to the master password and the cost of Argon2id. |
| T3 | The server changes ciphertext, or swaps one item or version for another. | AEAD with the item identifier and version in the associated data (AAD), so ciphertext presented as another item or version fails to decrypt. A device signature covers each operation. | An old version with its own label still decrypts, so only the defenses in T4 and T5 catch it. The server can also return garbage, but devices keep their local copies. |
| T4 | The server drops, reorders, or replays operations. | Each operation is signed and includes the hash of the operation before it, so a gap, a new order, or a repeat breaks the chain. | The server can withhold the newest operations. A device cannot tell "nothing new" from "something hidden" with the server as its only source. |
| T5 | The server rolls back to an old state. | Each device remembers the newest history that it accepted and rejects any history that does not extend it. | A device with no memory cannot detect this. Enrollment gives a new device a starting point. A device whose own files came from an old copy misses a rollback to a later point. A device restored from a backup file starts a new log and cannot tell what the old log held. See T33. |
| T6 | The server forks history and shows each device a different branch. | Devices compare the heads of their logs. Signed heads that conflict show that the histories diverged. | Conflicting heads do not show whether the server or a device caused the split. See TM8. Detection waits until the two devices on different branches compare heads through a path that the server does not control. A person with one device has nothing to compare. This limit applies to [any untrusted server](https://www.usenix.org/legacy/event/osdi04/tech/full_papers/li_j/li_j.pdf). |
| T35 | The server invents a statement by a device that does not exist, so that the person sees a lasting warning and learns to ignore it. | The person can end the warning, but only after a [signed comparison](specs/sync-protocol.md#signed-comparison) with every current member of the vault, without the server (decided). A comparison that finds a fork stops sync. The dismissal keeps the statement as evidence. | A fork that a revoked device started is not caught, because nobody compares with it. The server can later show that branch to current members too. A person who revokes a device to end the warning accepts this. The server can start the warning again at no cost, and each time every device has to be compared again. A lost device blocks the dismissal until the person revokes it, and the server can refuse that operation. A person who has one device left, or who cannot reach the others, starts a new log instead. See T45. Whoever holds the signing key of a stolen device can sign a false match until the device is revoked. |
| T45 | The server forks the log or invents a warning, and then tries to make the app forget it. Or the person starts a [new log](specs/sync-protocol.md#starting-a-new-log) to leave the warning, and loses changes or takes in changes of the other branch without noticing. | No server message ends a frozen state or a warning. A new log needs the master password on the device, a new vault ID, and a new vault key (decided). It takes every version that this device had, and nothing of another branch. The old log stays in an archive with the evidence until the person deletes it. Another device enters only through a new enrollment, sees that the log is new, and adds its own changes only when the person chooses them. | The server can start a warning in the new log at no cost. Only another server, or no server, ends that. The other devices stay on the old log and do not know about the new one until the person enrolls them. Versions that the person did not add from an archive are only on that device and in no new backup file. If a stolen member wrote changes that this device had accepted, they are in the new log. A new log keeps the device keys, so it does not remove someone who copied them. It contains no [agents](specs/agent-access.md#after-a-restore-or-a-new-log), but devices that are still on the old log keep making bundles for the old ones. An independent witness for log heads could reveal a fork earlier, and it is deferred as [SY-17](specs/sync-protocol.md#open-questions). |
| T7 | The server studies metadata. | Send only the metadata that sync needs. `docs/specs/sync-protocol.md` must list every field that the server can see. | The server learns IP addresses, device count, sync times, and approximate sizes. Whether to pad sizes is open. |
| T8 | The server learns the master password at login. | Login never sends the password. [OPAQUE](https://www.rfc-editor.org/rfc/rfc9807) was proposed, and the choice is open. | OPAQUE alone does not stop a compromised server from guessing the password offline. The login secret must also depend on the Secret Key. |
| T9 | Two devices write at once and the storage provider loses one write. | Storage must support atomic conditional writes. Devices merge conflicts in a deterministic way. | A provider can claim this property and fail to provide it. The merge rule is open as V3. |
| T10 | One account reads or changes another account's data on a shared server. | The server authorizes every request. Encryption and signatures still hold if authorization fails. | A server bug can expose ciphertext and metadata, or delete stored data. |

A self-host operator gets no more trust than any other server. Self-hosting changes who holds the metadata. It does not change the cryptographic guarantees.

### Hosted server

The project will run a paid [hosted server](project-goals.md#hosted-sync-server), and the app will offer its address during setup (decided). **The hosted server is untrusted exactly like a self-hosted one**, so T1 to T10 and T35 apply to it without change.

The built-in address only saves typing. It adds no trust (decided):

- The app holds no key that belongs to the hosted server's operator. The operator cannot vouch for a device, approve a change, or recover a vault.
- The app skips no check, warning, or approval because a vault uses the built-in address.
- An account is not a key. Signing in to one gives no access to a vault.

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T55 | The operator, a thief of its database, or a court order links a person to their vaults through account and billing records. | Billing is a separate system that never touches vault data (decided). Billing may know only a random account reference, the email address for receipts, the plan, and the payment status (decided in [HS-8](project-goals.md#hosted-server-decisions)). Store only what the service needs. | An email address identifies the account (decided in HS-1), and it often names the person. The hosted server must know which account pays for a vault. The operator can therefore link a customer to the vault's device count, IP addresses, sync times, and sizes. The payment provider keeps its own records. Someone who does not accept this can host their own server or not sync. |
| T56 | Someone takes over an account, for example through the person's mailbox, or imitates the sign-in page. | An account gives no vault access. The app never asks for the master password or the Secret Key to sign in to an account. Sign-in uses a one-time code, so no account password exists that could repeat the master password. A deletion of the server's copy waits 14 days, and the account holder can cancel it. After a plan ends, the server keeps its copy for 90 days. No deletion reaches a device (all decided in [HS-1, HS-6, and HS-7](project-goals.md#hosted-server-decisions)). | Whoever controls the mailbox controls the account, and a false page can pass on a one-time code. The attacker sees the account's data. They may end the plan, which stops edits, or start a deletion, which succeeds if nobody cancels it in time. A person can still type the master password into a false page. |
| T57 | The hosted server is down, closes, or suspends an account. One failure affects every customer at once. | The app is local-first (decided), and G8 applies. Any device can export the vault offline, and a person can move to another server at no charge (both decided in [HS-5](project-goals.md#hosted-server-decisions)). The move does not work until [SH-4](project-goals.md#required-changes-to-other-specs) is solved, which must happen before launch. If a payment fails or a plan ends, devices can still fetch and revoke for 90 days (decided in HS-6). | Until the server returns or the person moves, edits do not reach other devices, no device can join, and a revocation does not reach the other devices. |
| T58 | An attacker takes over the built-in address, for example through DNS, the domain registration, or a false certificate. | The attacker becomes A1 and gets no more than A1. The signature, rollback, and fork checks are the same for every address. The app follows no redirect to another origin. | Every customer is affected at once. The attacker can collect ciphertext and metadata, stop sync, and ask for account or payment data. Signing the server origin does not help here, because the attacker answers at the same origin. |
| T59 | A changed app or update replaces the built-in address. | The address is part of the source code, so a change is visible in review. The app shows the address before the first use. An update never changes the server of an existing vault. Signed releases are open as O3. | If only the address changed, the attacker is A1. **If the attacker controls the update, the address does not matter.** A malicious app can send the plaintext and the keys anywhere, as in T24 and T26. The project publishes the app and runs the hosted server, so whoever compromises its releases does not need the server. |

### Network

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T11 | An attacker reads or changes traffic. | TLS protects the connection. The protocol does not rely on TLS for G1 or G2, because the content is already encrypted and signed. | An attacker who breaks TLS becomes as strong as A1. An observer always sees timing and volume. |
| T12 | An attacker blocks traffic. | The app is local-first (decided). Edits stay on the device and sync later. | Devices drift apart until the connection returns. |

### Devices

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T13 | A thief copies the disk of a locked device. | The vault is encrypted at rest. Argon2id makes each password guess expensive. | If the Secret Key is stored on that device, the thief may have it too. The strength of the master password is then the main barrier, and a weak one will fall. |
| T14 | Someone uses an unlocked device. | Auto-lock closes the vault after inactivity and when the system sleeps or locks. Adding or revoking a device requires the master password again (decided). | Until the lock, the attacker sees everything that the owner can see, and what they copy stays exposed. If they also know the master password, they can enroll a device, which keeps access until the person revokes it. |
| T15 | Another local user reads vault files or leftover data. | Files are readable only by their owner, and they hold only ciphertext. | The operating system enforces this rule. An administrator can bypass it. |
| T16 | Secrets stay in memory, swap, hibernation files, or crash dumps. | Memory hygiene: hold secrets for as short a time as possible, erase them after use and on lock, and keep them out of logs and errors. | Erasure is best effort. See [the BLOOD limits](#cryptographic-implementation-risk). |
| T17 | Another process reads a copied password. | The app marks a copy that the browser extension asked for as secret, where the operating system has a way to do so (decided for one-time codes). The app clears the clipboard after a short delay, only if the clipboard still holds the value that the app put there. | Any process that can read the clipboard can read it first. Clipboard history and clipboard sync can keep a copy that the app cannot remove. The mark is a convention, and a program can ignore it. |
| T18 | An attacker enrolls their own device. | An enrolled device approves the new one through a QR code. The approval must cover the new device's public keys, so that the server cannot replace them. The person must enter the master password for each approval, and every other enrolled device shows a notice (both decided). | A person can be tricked into approving an attacker's code, and then enters the password themselves. Only the app enforces the password, so malware that can use the device key can approve a device without it. The server can hide the notice. |
| T19 | A revoked or stolen device keeps reading or writing. | Revocation removes the device from the signed device list and rotates the vault keys. It requires the master password, and every other enrolled device shows a notice (both decided). | The device keeps everything it had. Rotating only the vault keys is not enough, because the device may also have the account key and the item keys. See TM1. The server can delay the news of a revocation. Until another device learns of it, that device uses the old keys and accepts the revoked device's operations. Devices that know of the revocation list those that have not confirmed it. |
| T20 | Someone replaces the local vault file with an older copy. | AEAD and signatures reject altered data. | The old copy is valid, so the app cannot detect this from the file alone. Sync can reveal it if the server is honest. |
| T21 | The person loses every enrolled device. | The person restores a backup file with the Secret Key from the Emergency Kit and the master password, and can then enroll to sync again (decided). The sync protocol does this with a new log. Setup does not complete until the person proves that they saved the kit. | Changes after the last backup are lost. Without a backup file, the Secret Key, or the master password, the vault is lost for good, even if the server still has a copy. The lost devices stay members of the old log, because no device is left to revoke them. |

### Recovery

The [sync protocol](specs/sync-protocol.md#recovery) says how a restore works. `docs/specs/vault-format.md` will define the kit and the backup file.

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T31 | Someone copies a backup file and guesses the master password offline. | A backup file opens only with both the Secret Key and the master password (decided). | A leaked Secret Key leaves only the master password and the cost of Argon2id. A copied file keeps opening with the secrets of its time, even after the person changes them. |
| T32 | Someone finds or copies the Emergency Kit. | The kit alone opens nothing on the server, because no device key is on it. The instructions tell the person where to keep it. | A kit with the master password written on it, together with a backup file or a locked device, opens the vault. A printer, a download folder, or a cloud drive can keep a copy of the PDF. |
| T33 | Someone deletes the newest backup file or replaces it with an older one. | The app detects a changed file. It shows the date of the file before the person relies on it. | An older file is valid, so the app cannot tell that a newer one existed. It also cannot learn this from the server, because the restored device is not a member of the old log. |

### Malware with the user's privileges

This adversary is **out of scope while the vault is unlocked, and at every later unlock**. Malware can record the master password, read the Secret Key from the disk, and act as the user. No design in the app can prevent that, and the product must not claim otherwise.

Two narrower statements remain true:

- Malware that gets only the files of a locked vault is no stronger than the thief in T13. That stops being true if it also reads the app's memory or the operating system's key storage, or if it stays until the next unlock.
- Auto-lock, memory hygiene, and clipboard clearing reduce what malware finds. They raise its cost and are not a security boundary.

After malware ran on a device, changing the master password is not enough. From a clean device, the person must first remove the affected device and every device that they do not recognize. They must then replace the master password, the Secret Key, and every key in the hierarchy. Only then is it safe to change the passwords stored in the vault. How the app does this is open as TM1.

### Agents

The [agent access](specs/agent-access.md) specification defines tokens, scopes, bundles, and audit logs. The [command-line client](specs/cli.md) specification covers `seirei`.

**A prompt-injected agent is outside the reach of cryptography.** It has a valid token, and it asks for secrets that a person allowed. Every check passes, and the secret leaves through the agent. The UK's NCSC writes that prompt injection attacks ["may never be totally mitigated"](https://www.ncsc.gov.uk/blog-post/prompt-injection-is-not-sql-injection). The mitigations for T38 are policy and interface only. The product must not claim that they stop such an agent.

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T36 | Someone steals an agent token, for example from a job log, a repository, or an environment variable. | The token opens only one agent's bundles. It has a fixed prefix, so that scanners find it. It expires after 90 days unless the person chose otherwise, and a person can revoke it with the master password. `seirei` never writes it to a file, and does not pass it to child processes. | The thief reads everything in scope until the revocation, and keeps it forever. Bundles that were copied earlier also stay readable. The person must change those passwords. A thief who does not use `seirei` leaves no use record. Any process of the same user can often read a token in an environment variable. |
| T37 | A malicious agent tries to read items outside its scope, with all files of the device and all data of the server. | Items outside the scope are never sealed to the agent's key. The agent never gets a vault key. | None from the files alone, if the cryptography is sound. An agent that runs as the same operating system user as an unlocked app is as strong as A7. |
| T38 | Hostile text makes an honest agent leak a secret in its scope. | **Policy and interface only:** small scopes, run only by default, masked output, a warning before the token exists, and advice to use credentials with few rights. | **The agent can still leak every secret in its scope.** Nothing in this design prevents it. |
| T39 | A revoked agent keeps reading. | Each bundle has a new key, wrapped only to agents that are not revoked. The log orders the revocation before every later version, so a device that is only behind cannot publish one. The app lists the devices that have not confirmed the revocation. | A hostile server can put a device that does not know of the revocation on its own branch of the log, as in T6. The agent can read that device's later edits until the devices compare heads. A device that has not learned of the revocation can put its own unsent edits into its local bundle. Versions that did not change since the revocation stay known to the agent. |
| T40 | A stolen device adds an agent, or widens the scope of one, and keeps reading through it after its own revocation. | The revocation of a device also selects every agent that the device added or changed, and computes that list again after a lost race. The approval names the ones that remain. | A person can keep the agent by mistake. The exceptions of T39 apply. |
| T41 | A revoked device or the server gives an agent an invented or an old secret, for example a password for a server that the attacker controls. | A device signs each bundle. The client checks that the signer is a member now, and never goes back to an older bundle. | A client without stored state, such as a job in a new container, cannot detect an older bundle. A stolen device that is not revoked yet can sign any content. |
| T42 | A secret leaks from the process that uses it, through arguments, the environment, output, or a file. | `seirei` takes no secret as an argument, refuses to write one into a regular file, and hides values in the output of a child process. | Other processes of the same user can often read a child's environment. The child can write the secret anywhere. |
| T43 | Someone changes or removes use records to hide a leak. | The agent signs and chains its records. Devices sign checkpoints into the operation log. One device's checkpoint never blocks another one's. | A stolen device can sign a false checkpoint, which causes a warning that lasts until a person sets it aside. The server can hide records that no checkpoint covers yet. It can also delete older ones before their 90 days end, and a device that has not read them shows only that they are missing. An agent can write no record, or a false one. The exposure list does not depend on them. |
| T44 | The server studies agents. | Names, scopes, and use records are sealed. Bundle sizes are padded. | The server sees how many agents exist, when they fetch, and when a bundle changes. |

### Browser extension

The [browser extension](specs/browser-extension.md) specification defines the extension, its link to the app, and its performance limits. Guilherme answered EX-1 to EX-32 on 2026-12-31, and decided that a person can change the limits in the app. The specification lists the [decisions](specs/browser-extension.md#decisions) and the questions that are still open. "Decided" in this table means these answers.

These answers accept more risk than the specification had recommended: filling on the whole site (T48, T54), filling on `http` (T60), saving from the browser (T61), searching the whole vault (T62), copying one-time codes (T63), higher limits (T50), listing an "exact host" login on other hosts after the shortcut (T48), offering to save after a login (T61), a list of websites without save offers (T67), and the signing key on a computer for daily work (T64), without a second protection (T65). One answer accepts less: a login for `https` is never filled on `http` (T60).

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T46 | A malicious page asks for the login of another site, or copies the look of that site. | The browser reports the page's origin, and the app compares its site with the saved website. The menu shows the host that the login belongs to, and also the page's host if the two differ. The extension never fills a search result on another site (decided in EX-24). | A person can copy a password into a false page, also with the copy buttons of the search. A wrong saved website makes a wrong match. |
| T47 | A malicious page hides, covers, or moves the inline menu, so that a click on something else fills a login ([clickjacking](https://marektoth.com/blog/dom-based-extension-clickjacking/)). | The menu is a page of the extension in the browser's top layer. It accepts a click only after Chrome has reported it [fully visible](https://web.dev/articles/intersectionobserver-v2), and only if it has not moved. Frames have no menu, because the page around a frame can move all of it. | A page can still ask the person to click on a visible menu. A flaw in Chrome's visibility check defeats this. |
| T48 | An attacker runs a script in an honest site, or controls another host of the same site, such as a forgotten blog or a subdomain that points to an abandoned service, and waits for a login. | Nothing is filled without an action by the person. The menu shows both hosts if they differ, and the shortcut then opens the menu instead of filling (decided in EX-23). A person can set a login to "exact host" (decided). Another host then never gets an offer of that login by itself. Only the shortcut lists it there, and the person has to pick it and confirm a text that names both hosts. | **One choice in the menu gives the login of the whole site to any host of it, without a second question** (decided in EX-2). The weakest host of a site therefore decides how safe the login is. A one-time code goes the same way (EX-8), so the attacker can get both factors at once. A person can overlook the second host in the menu. **"Exact host" does not stop a person who uses the shortcut on the hostile host, picks the login, and confirms.** A page can ask for the shortcut in its text, but cannot press it. If the page controls its own process, it can also move the menu, see T53. Such a host can also test guesses for the password of any login of the site, also an "exact host" one, see T61. See N10. |
| T49 | An embedded frame from another origin asks for a login. | The app compares the frame's own origin, never the origin of the page around it. A person can fill a frame only from the popup, which no page can cover, after a confirmation each time that names the frame and the page around it (decided). If only a page around it is on `http`, the confirmation says that this page is not encrypted and can be false. | The person can confirm by mistake. |
| T50 | An attacker publishes a malicious update of the extension, as [happened to Cyberhaven](https://techcrunch.com/2024/12/27/cyberhaven-says-it-was-hacked-to-publish-a-malicious-update-to-its-chrome-extension/) in 2024. | The extension holds no vault and no key of it. The app releases one login for each request, and limits logins and sites to 20 in a minute and 120 in a day each. These are defaults that only the app can change (decided). A person can require a confirmation in the app for a login. The app confirms every write. Uploads need [a signing key](https://developer.chrome.com/docs/webstore/update) that the publisher account does not hold. No code comes from the network. | **The update can name any origin, so it can collect up to 120 logins in a day with the default limits while the app is unlocked, and it can read every page and everything that the person types there.** With the search, it can pick the most valuable logins first, see T62. It can claim a confirmation in the menu or the popup, or the use of the shortcut, but not a confirmation in the app. "Exact host" and the rule for `http` therefore do not hold against it. It can close a window that the person reads and open a request for such a confirmation in its place. That window ignores clicks for 2 seconds and says that it is another request, but the person can still click without reading. Browsers install updates without asking. T64 says how an attacker could get the key. |
| T51 | A program registers a false native messaging host, to collect data or to offer false logins. | The app signs each session with a key that the extension stored at pairing. The person compares a code at pairing, and confirms it on both sides. Without a valid signature, the extension sends no website and no login. | Such a program can still show a false "locked" state, and open a copy of the app's window when the person clicks to unlock. It has the user's privileges, so it can also attack the browser or the app directly. See A7. |
| T52 | Another extension, another program, or another local user connects to the app and asks for logins. | Pairing needs the master password in the app and a comparison of codes (decided). The browser starts the host only for the extension's ID. The socket belongs to the user, and the app checks who is on the other side. The app answers only a paired key, and only while it is unlocked. | A program of the same user that steals the pairing key is as strong as A14. See A7. |
| T53 | A web page takes over the process that draws it, and speaks to the extension as the content script. | The worker takes the origin from Chrome, not from the message, and treats every message as hostile. The app gives a content script no list of titles or usernames. Only the menu shows them. | Such a page gets the login of its own site after the person chooses it. It can lie about the pages around a frame, but not about its own origin. It can also move the menu under the pointer and hide that, and so get a login of its own site with a click that was meant for something else. How well Chrome separates sites is outside this model. |
| T54 | The app's copy of the [Public Suffix List](https://publicsuffix.org/) is old or wrong, so that two owners look like one site. | The list is part of the app, and each release should contain the current one. The menu shows both hosts if they differ, and the shortcut then opens the menu instead of filling (decided in EX-23). A login with "exact host" uses the list only after the shortcut, and then needs a confirmation. | "Same site" is the default (decided in EX-2), so **the page of one owner gets the login of the other after one choice.** A new shared hosting domain is missing until the app updates. |
| T60 | The person fills a login on an `http` page. A network attacker reads it, or changes the page to send it elsewhere. The attacker can also send the person to an `http` copy of a site that has `https`. | A login that was saved for `https` is never filled on an `http` page, and no confirmation changes this (decided in EX-22). The extension therefore fills nothing into the `http` copy of an `https` site. Each fill of a login that was saved for `http` needs a confirmation with a clear warning, which cannot be switched off (decided). The shortcut never fills there at once. An `https` frame inside an `http` page can get a login that was saved for `https`, only from the popup and after a confirmation (decided in EX-32). The confirmation says that the page around the frame is not encrypted. | **For a login that was saved for `http`, the warning is the only defense.** A person who often fills on `http` learns to ignore it. The person can still type or paste any password into an `http` page, also a copy from the search, and can save an `http` website for a login in the app. The `http` copy can test guesses for the password of the site through offers, see T61. The offer compares with logins for `https` too, because it would otherwise ask the person to save the same password for `http`. The attacker also controls the page around an `https` frame. They can show false text next to it, or put a frame there that the person does not expect. They cannot read what the frame gets, and cannot cover the popup. |
| T61 | A page or a compromised extension writes a false login into the vault, also through the offer after a login form, or replaces a good password, to lock the person out, to make them use the attacker's account, or to give them a password that the attacker knows. | The app confirms every save and every update, and limits how many it asks for (decided). Offers count toward the same limit (decided in EX-26). The person can turn offers off for a website in the window of an offer (decided in EX-31). A page causes an offer only if the person clicked or pressed a key there shortly before. The website comes from the browser. An update changes only the password and keeps the last 5 old ones (decided in EX-27). The app generates passwords itself. The answer to an offer never says whether the password was already in the vault. | A person can confirm without reading, and an offer that nobody asked for makes that more likely. The extension cannot tell whether a login worked, so an offer can contain a wrong password. After a click, a page can cause offers until the limit is reached, or until the person chooses "never" for its site. The person then cannot save from the browser until the time is over. If the window takes the focus, the page can notice an offer, and so test a guess for a password of its site, on every host of it and also on `http`. A compromised extension can test guesses for any site. It uses up most of the windows, sends an offer, and sees whether the next save still gets one. Both ways need a wrong guess to open a window that the person sees, and both stop at the limit. The window shows the host and the username, and a wrong password is easy to miss. A newer offer can replace a good one: a code in a field that looks like a password field, a form that a page sends after a click, also a page of another site with an invented password, or false values of a compromised extension while the person reads. The new window ignores clicks for 2 seconds. Old passwords stay in the vault and its backups. A compromised extension sees every password that it carries to the page, also a generated one. A login that is saved into a vault in the scope of an agent reaches that agent too. |
| T62 | A compromised extension uses the search to list the whole vault. | A result contains the title and the websites, never a username or a secret. Each secret is released separately, under the limits of T50 (both decided). The app answers at most 60 searches in a minute before it asks the person (decided in EX-24). | **The attacker learns which accounts the person has, while the app is unlocked.** This is sensitive by itself, helps with phishing, and shows which logins to ask for first. The limit on searches only slows this down. |
| T63 | Another program reads a one-time code from the clipboard. The app copies it each time a person picks a login that has one (decided in EX-8). | The app makes the copy itself, marks it as secret where the operating system has a way to do so, and clears it like other copies (decided). The extension has no access to the clipboard. On GNOME with Wayland, the app makes no copy and says so (decided in EX-29). | The same as in T17. The code is valid for a short time only, but a program that also has the password can use it in that time. The copy happens without a separate request, and it replaces what was on the clipboard. |
| T64 | Someone takes over Guilherme's MacBook, for example through a bad npm package or malware, and signs a malicious update with the key on it. | Verified uploads need the key and the account. The key is not in the repository. | **Accepted risk** (decided by Guilherme in EX-18, against the recommendation of a separate device). The key, the store account, and the merge checks with their npm packages are on one computer, so one compromise is enough to reach everyone who uses the extension. T50 says what such an update can do. |
| T65 | Someone copies the signing key from Guilherme's MacBook, for example from a file or a backup, and also gets into the store account. | An update needs both the key and the account. Google requires [2-Step Verification](https://developer.chrome.com/docs/webstore/program-policies/two-step-verification) for every account that publishes in the Chrome Web Store. | **Accepted risk** (decided by Guilherme in EX-28 for now, against the recommendation). The key has no password of its own, so a copy of it works at once. The account has no physical security key, so a false sign-in page or a stolen browser session can be enough. The second protection of T64 is missing for both. Revisit this before many people use the extension, or if the key moves to another computer. |
| T66 | Someone raises the limits of the extension, so that a compromised extension (T50) can take more logins and open more windows. This can be a person at the unlocked app (A5), or the owner, after a false instruction. | Only the settings of the unlocked app change a limit, never the extension or a page (decided). Changing one needs the master password, and each has a highest value of ten times the default (decided in EX-30). The values are sealed with the account key, and never sync. A damaged value stops the extension instead of bringing back the default. | A person can be talked into raising a limit. With the highest values, a compromised extension gets up to 1,200 logins in a day. Someone who replaces the account with an old copy brings back the old limits, see T20. Malware is as strong as in A7. |
| T67 | A page or a compromised extension gets a website onto the list of websites without save offers, or finds out what is on it. | Only the person's click in the window of an offer adds a website, never the page or the extension. The settings of the app show the list, and the person can undo an entry (all decided in EX-31). The window belongs to the app, ignores the first 500 ms, and names the website. No message reads or changes the list. The account key seals it, and a damaged list stops all offers instead of counting as empty. An entry releases no login and saves none. | A compromised extension can name any website in an offer. A person who clicks without reading can then mark a website by mistake, and gets no offer for a new or changed password there until they undo it. **An entry covers the whole site.** A hostile host of the site, or a network attacker on its `http` copy, can cause offers after each click until the annoyed person selects "never". The offers for the honest hosts of the site, also on `https`, then stop too. The window says that the choice covers the whole site. Such an extension can also test whether a website is on the list, with the method of T61: a wrong password there opens no window. A person at the unlocked app (A5) can read and change the list. Someone who replaces the account with an old copy brings back the old list, see T20. |

### Supply chain

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T22 | A malicious npm package runs in the server. | The server never has plaintext or keys (decided), so a bad package is no stronger than A1. Keep dependencies few, pinned by a lockfile, and reviewed. | The package can read metadata, delete data, and steal the server's credentials. |
| T23 | A malicious npm package runs in development or in the local check command. | Keep release secrets and deployment credentials out of the environment that runs the checks. | A developer's computer is exposed when a package runs there. The signing key of the extension is on such a computer, see T64 and T65. |
| T24 | The BLOOD compiler, standard library, or a library is compromised. | Pin exact versions and verify checksums. B2 and B8 are open. | This attacker defeats every goal on this page, because the toolchain produces the app. A checksum proves that a file did not change. It does not prove that the file is honest. |
| T25 | A GitHub Action or workflow is compromised. | Does not apply. The project does not use GitHub Actions. | GitHub still hosts the code and the pull requests, and it remains trusted. |
| T26 | An attacker publishes a fake or altered release. | Signed releases. How to sign and distribute them is open as O3. | Until O3 is answered, a person cannot verify a download. |
| T34 | A change is merged although its checks failed or never ran. | The checks run through the repository's local check command before a merge, and the pull request notes the results. | GitHub does not enforce this. The note can be wrong, and a compromised computer can report a false result. |

BLOOD's own [security policy](https://github.com/anomalyco/blood/blob/v0.0.30/.github/SECURITY.md) says that a package allowed to run native code has all of the program's privileges, and that its ownership checker still accepts some unsafe programs.

### Cryptographic implementation risk

A correct design fails if the code under it is wrong. This is the largest known risk in the project today.

These facts come from the BLOOD v0.0.29 sources, read on 2026-12-31. The v0.0.30 sources have the same `std` and `crypto` packages, compared on 2027-01-01:

- `std.crypto` is ["early pre-alpha and unaudited. Do not use it in production."](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/README.md) Its Argon2 code is outside the project's constant-time and Wycheproof checks.
- [`crypto.awslc`](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/crypto/awslc/README.md) binds AWS-LC and the reference Argon2 code. The bindings are also unaudited.
- Neither offers XChaCha20-Poly1305, the proposed AEAD. `std.crypto` has ChaCha20-Poly1305 with a 96-bit nonce, and `crypto.awslc` has AES-GCM.
- Both check that an Ed25519 public key has prime order, and both accept a signature whose `R` is the identity, which the [sync protocol](specs/sync-protocol.md#ed25519-verification-rule) rejects. In 0.0.28, `crypto.awslc` did not check the key.
- [`Secret<T>`](https://github.com/anomalyco/blood/blob/v0.0.30/std/crypto/secret.blood) erases its contents and refuses to print them. It does not lock memory pages, a runtime trap skips the cleanup, and copies can remain in registers or on the stack.

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T27 | A primitive gives wrong output or leaks a secret through timing. | Published test vectors on both the app and the server, and an independent review. S2 and S4 are open. | Test vectors do not find timing leaks or every wrong result. |
| T28 | A nonce repeats under one key and exposes data. | The proposed XChaCha20-Poly1305 has a 192-bit nonce, which is large enough to choose at random. | A broken random generator defeats this. A cipher with a 96-bit nonce needs stricter rules. |
| T29 | Two implementations disagree about whether a signature is valid, so devices split. | The protocol defines [one validation rule for Ed25519](https://eprint.iacr.org/2020/1244), and shared vectors cover its edge cases. The server and the vault core both implement the rule and pass these vectors. TM7 records the decision. | The vectors cover known edge cases, not every possible input. |
| T30 | One ciphertext decrypts under two keys, which can [help an attacker guess a password](https://eprint.iacr.org/2020/1491). | `docs/specs/vault-format.md` must say whether each use needs a key-committing construction. | Neither XChaCha20-Poly1305 nor AES-GCM commits to its key. |

Until S2 and S4 are answered, this model makes no claim that real passwords are safe in Seirei Pass.

## How to check these properties

The [design principles](design-principles.md#verify-beyond-example-tests-where-failure-costs-most) say when to go beyond example tests. This table assigns a method to each property.

| Property | Method | Goals |
| --- | --- | --- |
| Devices with the same operations reach the same state, and no accepted edit disappears without a notice. | TLA+ | G9 |
| No device accepts a rollback, and devices that compare heads detect a fork. The model includes a server that drops, reorders, replays, and forks. | TLA+ | G3, G4 |
| A person can end the warning about an unknown device only after a comparison with every current member, and this hides no fork except one with a revoked device. | TLA+ for the rule, and simulation tests for the app | G4 |
| Only the person can end a frozen state that a fork caused, by starting a new log. The new log takes in nothing of another branch without the person's choice, and loses nothing that the device had. | TLA+ for the rule, and simulation tests with crashes for the app | G3, G4, G9 |
| Revocation stays correct when it races with edits from other devices. | TLA+ | G2, G7 |
| An attacker who controls the server and the network never learns a vault key, the master password, or the Secret Key. | ProVerif or Tamarin | G1 |
| A device enrolls only after approval of that exact device. | ProVerif or Tamarin | G6 |
| The app makes the same checks with the built-in address as with a typed one. | The hostile server tests of the app, run with both | G1 to G4 |
| The app signs a device addition or revocation only after the person enters the master password for that change. | TLA+ for the rule, and ordinary tests for the app | G6 |
| A device that accepts a device addition or revocation that it did not make stores a notice, also after a crash. | TLA+, and simulation tests with crashes | G10 |
| A revoked device that cooperates with the server cannot read data that a device writes after it learns of the revocation. | ProVerif or Tamarin | G7 |
| The server's records and backup files do not let an attacker test a password guess without the Secret Key. | ProVerif or Tamarin | G1, G5 |
| An agent never reads an item outside its scope, or a version that enters the log after its revocation. No agent of a stolen device outlives it. | [TLA+](../verification/tla/agent-access.md) for the rules, ProVerif or Tamarin for the keys, and tests that try every key on every sealed box | G11, G12 |
| A use record under a checkpoint cannot disappear unnoticed, and `seirei` records each use before it releases a secret. | TLA+ for the rules, and simulation tests with crashes | G13 |
| A page never gets a login for another site, and no hidden, covered, or moved menu accepts a click. | Generated origins against the app's matcher, and hostile pages in each supported browser | G14 |
| No `http` page gets a login without a confirmation for that fill, and none ever gets one that was saved for `https`. An `https` frame inside it gets one only from the popup, after a confirmation. | Generated origins, and tests in a real browser | G14 |
| Another host of the site gets an "exact host" login only after the shortcut and a confirmation. | Generated origins, and tests in a real browser | G14 |
| The extension writes no login, title, username, or website to disk. | Tests that search the browser profile for planted values | G15 |
| A search result contains only the title and the websites. | Generated items with planted values in every other field | G15 |
| No message from the browser changes a limit of the extension or the list of websites without save offers. A damaged limit never becomes a higher one, and a damaged list never counts as empty. | Generated messages against the app, and simulation tests with crashes and changed files | G9, G15 |
| No message from the browser changes the vault without a confirmation in the app. | Generated messages against the app, and simulation tests with crashes for the save | G16 |
| Both sides produce and accept the same bytes, including Ed25519 edge cases. | Shared test vectors | G2 |
| Changed ciphertext, AAD, or signatures are always rejected, and malformed input never crashes the app. | Property tests with generated input | G2, G9 |
| A crash during a save or sync leaves a valid vault. | Simulation tests with disk and network faults | G8, G9 |
| The sync code matches the TLA+ model under a hostile server. | Simulation tests with recorded seeds | G2, G3, G4 |
| Known plaintext and keys never appear in server requests, logs, or files. | Tests that search for planted values | G1 |
| Auto-lock and clipboard clearing happen on time. | Ordinary tests with a simulated clock | G5 |

Each method has limits:

- TLA+ checks a model with a small number of devices and operations. It says nothing about code that differs from the model.
- ProVerif and Tamarin assume that the primitives are perfect. They do not find T27, a weak random generator, or a timing leak.
- No method here proves that a secret is gone from memory.

Whether these methods can run on BLOOD code directly is open as B9.

## Open questions

Only Guilherme can close these questions, except where an entry says that a recommended default settled it. They use the prefix `TM` so that they do not collide with the IDs in the [project goals](project-goals.md#open-questions-for-guilherme).

- **TM1.** What does revocation rotate? The intended design rotates the vault key. If all devices share an account key that wraps the vault keys, a revoked device can unwrap the new vault key as well. G7 then also needs a new account key, or vault keys wrapped separately for each device. New data also needs new item keys, because the revoked device may know the old ones. If the device held the Secret Key, should that change too?
- **TM2.** Partly answered in [issue #12](https://github.com/seirei-app/seirei-pass/issues/12). Any enrolled device can enroll or revoke another after the person enters the master password on it again, and every other device shows a [notice](specs/sync-protocol.md#device-changes). A person who has lost every device restores a backup file and starts a [new log](specs/sync-protocol.md#recovery). A person who wants to leave a fork warning starts a [new log](specs/sync-protocol.md#starting-a-new-log) from a device that still works. Still open: what is the first trusted entry that a client checks the device list against? The sync protocol proposes the `genesis` operation.
- **TM3.** What does the QR code contain, which device shows it, and does the person compare a short code on both screens? The code must be useless to someone who photographs it.
- **TM4.** Where does a device keep the Secret Key and its device key? Operating system key storage could strengthen T13, but it depends on B4 and P3.
- **TM5.** How does a device log in to the server? OPAQUE was proposed. A signature from the device key might be enough. Recovery does not use the server, so a person with no enrolled device does not need to log in.
- **TM6.** Which AEAD does the project use, given that BLOOD v0.0.30 has no XChaCha20-Poly1305? Does any use need key commitment? This depends on S2.
- **TM7.** Decided on 2026-12-31: the strict [Ed25519 verification rule](specs/sync-protocol.md#ed25519-verification-rule) of the sync protocol, with the key check K1 to K4 and the signature check S1 to S6. The server and the vault core already implement it. This is a recommended default. It was taken under Guilherme's rule of that date, which settles small details of a specification with the recommended default. Guilherme did not answer this question separately.
- **TM8.** How do devices compare log heads without trusting the server, and what does the app do after it detects a fork? The sync protocol proposes answers. Guilherme decided in [issue #25](https://github.com/seirei-app/seirei-pass/issues/25) that a [new log](specs/sync-protocol.md#starting-a-new-log) ends the frozen state. How does the app treat an honest device whose own files came from an old copy, which can look like a fork? A device restored from a backup file starts a new log and does not have this problem.
- **TM9.** Which metadata may the server see, and should the app pad sizes?
- **TM10.** What are the Argon2id parameters, the auto-lock delay, and the clipboard delay? Each value needs a [research log](empirical-research.md) entry. The clipboard delay also applies to the one-time codes of T63.
- **TM11.** Is it acceptable that the app cannot detect an old copy of the local vault file (T20)?
- **TM12.** Which tool models the cryptographic protocol, ProVerif or Tamarin? B3 also asks whether models may use a language other than BLOOD.

The questions about agents have the prefix `AG`. Guilherme answered all of them, and the [agent access specification](specs/agent-access.md#decisions) lists the answers.

These questions in the project goals also affect this model: B2, B3, B4, B5, B6, B8, B9, P2, P3, S2, S3, S4, S5, V3, V5, and O3.

## When to update this page

Update this page in the same pull request when a change does any of the following:

- Adds an asset, a trust boundary, an extension permission, or a kind of data that leaves the device.
- Changes key derivation, the key hierarchy, enrollment, revocation, or the operation log.
- Closes an open question that this page depends on.
