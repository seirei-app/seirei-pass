---------------------------- MODULE AgentAccess ----------------------------
(***************************************************************************)
(* The scope and revocation rules of docs/specs/agent-access.md: devices   *)
(* that publish bundles for agents, agents that try to read more, and a    *)
(* stolen device that works with a hostile server.                         *)
(*                                                                         *)
(* A hostile server can hide any suffix of the operation log from any      *)
(* device and any agent, for as long as it likes.  With CanFork, it can    *)
(* also accept an edit from a device that is behind, on a branch of its    *)
(* own.  Sync.tla covers how devices detect that.                          *)
(*                                                                         *)
(* `bundles` holds every bundle that anyone ever made.  It never shrinks,  *)
(* so an agent can read every bundle that was ever sealed to its key, and  *)
(* a hostile server can offer an agent any of them at any time.            *)
(***************************************************************************)
EXTENDS Merge

CONSTANTS
  Honest,      \* Devices that follow the specification
  Thieves,     \* Members whose signing key and vault keys the adversary has
  Agents,      \* Agents that a device can add
  Items,       \* Items of the vault
  Scopes,      \* The scopes that a person can give, as sets of items
  Sources,     \* Where devices publish: "server", "local"
  MaxEdits,    \* Bound on edits by all people together
  MaxChanges,  \* Bound on operations that change agents or devices
  MaxForged,   \* Bound on bundles that the adversary signs
  CanFork      \* Whether the server can put a device on its own branch

VARIABLES
  log,      \* The operation log after the founding operations
  known,    \* For each honest device, how much of the log it has verified
  outbox,   \* For each honest device, its edits that are not in the log
  branch,   \* For each honest device, its edits that only its own branch holds
  bundles,  \* Every bundle that anyone ever made
  cli       \* For each agent, what its command-line client has verified.  `best`
            \* is a ghost: the newest position that it ever accepted.

vars == <<log, known, outbox, branch, bundles, cli>>

Devices == Honest \union Thieves

----------------------------------------------------------------------------
(* The log *)

NoOp == [kind |-> "none", author |-> 0, version |-> [item |-> 0, id |-> 0],
         agents |-> {}, scope |-> {}, devices |-> {}]

BaseVersion(i) == [item |-> i, id |-> 0]
Poison == [item |-> 0, id |-> -1]

Prefix(n) == SubSeq(log, 1, n)

Members(l) == Devices \ UNION {l[n].devices : n \in DOMAIN l}

IsRevokedIn(l, a) ==
  \E n \in DOMAIN l : l[n].kind \in {"agent_revoke", "device_revoke"} /\ a \in l[n].agents

SetsOf(l, a) == {n \in DOMAIN l : l[n].kind = "agent_set" /\ a \in l[n].agents}

Newest(S) == CHOOSE n \in S : \A m \in S : m <= n

\* The scope of agent a after log l.  It is empty before the agent is added and
\* after it is revoked.
ScopeIn(l, a) ==
  LET sets == SetsOf(l, a)
      ends == {n \in DOMAIN l : l[n].kind \in {"agent_revoke", "device_revoke"} /\ a \in l[n].agents}
  IN IF sets = {} \/ (ends # {} /\ Newest(ends) > Newest(sets)) THEN {}
     ELSE l[Newest(sets)].scope

\* The version of item i that a device shows after log l.  Conflicts are the
\* business of Merge.tla.  Here the later operation wins.
CurrentIn(l, i) ==
  LET edits == {n \in DOMAIN l : l[n].kind = "data" /\ l[n].version.item = i}
  IN IF edits = {} THEN BaseVersion(i) ELSE l[Newest(edits)].version

\* The place of a version in the log.  0 is before the log, -1 is not in it yet.
PositionOf(v) ==
  IF v.id = 0 THEN 0
  ELSE LET at == {n \in DOMAIN log : log[n].kind = "data" /\ log[n].version = v}
       IN IF at = {} THEN -1 ELSE Newest(at)

Changes == Cardinality({n \in DOMAIN log : log[n].kind # "data"})

RECURSIVE Unsent(_)
Unsent(S) ==
  IF S = {} THEN 0
  ELSE LET d == CHOOSE x \in S : TRUE
       IN Len(outbox[d]) + Len(branch[d]) + Unsent(S \ {d})

Edits == Cardinality({n \in DOMAIN log : log[n].kind = "data"}) + Unsent(Honest)

----------------------------------------------------------------------------
(* Bundles *)

\* `seq` is the log position that the publisher claims.  `knew` is a ghost: how
\* much of the log the publisher had really verified.  No rule reads it.
Bundle(a, d, source, seq, knew, versions) ==
  [agent |-> a, publisher |-> d, source |-> source, seq |-> seq,
   knew |-> knew, versions |-> versions]

NoBundle == Bundle(0, 0, "none", 0, 0, {})

\* The scope that a publisher uses.  Without the first rule, it seals to an
\* agent that its own log has revoked.  Without the second one, it adds up
\* every scope that the agent ever had.
ScopeUsed(l, a) ==
  LET sets == SetsOf(l, a)
  IN IF Rule("stop-sealing-after-revocation") /\ ScopeIn(l, a) = {} THEN {}
     ELSE IF sets = {} THEN {}
     ELSE IF Rule("use-newest-scope") THEN l[Newest(sets)].scope
     ELSE UNION {l[n].scope : n \in sets}

\* What a device shows for item i, with log l and its later edits on top.
DisplayedBy(l, later, i) ==
  LET mine == {n \in DOMAIN later : later[n].item = i}
  IN IF mine # {} THEN later[Newest(mine)] ELSE CurrentIn(l, i)

\* Every bundle that honest devices may publish in a state.  A bundle for the
\* server holds only what the log holds.  A bundle in the local store also has
\* the edits of its device that are still in the outbox.
Publishable(l, k, o, f) ==
  LET Made(d, a, source) ==
        LET seen == SubSeq(l, 1, k[d])
            scope == ScopeUsed(seen, a)
            items == IF Rule("seal-only-scope") \/ scope = {} THEN scope ELSE Items
            verified == [n \in DOMAIN f[d] |-> f[d][n].version]
            later == IF source = "local" \/ ~Rule("publish-from-log-only")
                     THEN verified \o o[d] ELSE verified
        IN Bundle(a, d, source, k[d], k[d], {DisplayedBy(seen, later, i) : i \in items})
      makers == {d \in Honest : d \in Members(SubSeq(l, 1, k[d]))}
  IN {b \in {Made(d, a, source) : d \in makers, a \in Agents, source \in Sources} : b.versions # {}}

\* Devices publish everything that they may, at every step.  A device that
\* publishes less gives the adversary less, and every property below that uses
\* `bundles` says what is not in it.
PublishAll == bundles' = bundles \union Publishable(log', known', outbox', branch')

\* What the holder of agent key a can decrypt, with every file and every message
\* that ever existed.  Change sets are sealed with a vault key.  No agent has one,
\* unless a run hands it out.
Readable(a) ==
  UNION {b.versions : b \in {x \in bundles : x.agent = a}}
  \union (IF Rule("no-vault-key-for-agents") \/ SetsOf(log, a) = {} THEN {}
          ELSE {log[n].version : n \in {m \in DOMAIN log : log[m].kind = "data"}}
               \union {BaseVersion(i) : i \in Items})

----------------------------------------------------------------------------
(* Honest devices and their people *)

IsMember(d) == d \in Members(Prefix(known[d]))

Edit(d, i) ==
  /\ IsMember(d)
  /\ Edits < MaxEdits
  /\ outbox' = [outbox EXCEPT ![d] = Append(@, [item |-> i, id |-> Edits + 1])]
  /\ UNCHANGED <<log, known, branch, cli>>
  /\ PublishAll

\* The compare-and-swap on the head: only a device that verified the whole log
\* can append to it.
AtHead(d) == known[d] = Len(log) /\ branch[d] = <<>> /\ IsMember(d)

AppendBy(d, op) ==
  /\ log' = Append(log, op)
  /\ known' = [known EXCEPT ![d] = Len(log) + 1]

Send(d) ==
  /\ AtHead(d)
  /\ outbox[d] # <<>>
  /\ AppendBy(d, [NoOp EXCEPT !.kind = "data", !.author = d, !.version = Head(outbox[d])])
  /\ outbox' = [outbox EXCEPT ![d] = Tail(@)]
  /\ UNCHANGED <<branch, cli>>
  /\ PublishAll

\* The server accepts an edit from a device that is behind, and shows the result
\* to nobody else.  The edit is then in the verified log of this device.  The
\* two branches never join.
SendOnFork(d) ==
  /\ CanFork
  /\ IsMember(d)
  /\ known[d] < Len(log)
  /\ outbox[d] # <<>>
  /\ branch' = [branch EXCEPT ![d] = Append(@, [version |-> Head(outbox[d]), at |-> Len(log)])]
  /\ outbox' = [outbox EXCEPT ![d] = Tail(@)]
  /\ UNCHANGED <<log, known, cli>>
  /\ PublishAll

\* The server shows a device some more of the log.  It can stop anywhere.
Fetch(d, n) ==
  /\ IsMember(d)
  /\ branch[d] = <<>>
  /\ n \in (known[d] + 1)..Len(log)
  /\ known' = [known EXCEPT ![d] = n]
  /\ UNCHANGED <<log, outbox, branch, cli>>
  /\ PublishAll

\* Log validity: a revoked agent never returns.
MaySet(a, scope) ==
  /\ Rule("revoked-agent-never-returns") => ~IsRevokedIn(log, a)
  /\ scope # ScopeIn(log, a)

SetAgent(d, a, scope) ==
  /\ AtHead(d)
  /\ Changes < MaxChanges
  /\ MaySet(a, scope)
  /\ AppendBy(d, [NoOp EXCEPT !.kind = "agent_set", !.author = d, !.agents = {a}, !.scope = scope])
  /\ UNCHANGED <<outbox, branch, cli>>
  /\ PublishAll

RevokeAgent(d, a) ==
  /\ AtHead(d)
  /\ Changes < MaxChanges
  /\ ScopeIn(log, a) # {}
  /\ AppendBy(d, [NoOp EXCEPT !.kind = "agent_revoke", !.author = d, !.agents = {a}])
  /\ UNCHANGED <<outbox, branch, cli>>
  /\ PublishAll

\* Every agent that the revoked device added or changed goes with it, in the same
\* batch.  The second rule is the part about "changed".
AgentsOf(l, t) ==
  {a \in Agents :
     LET sets == SetsOf(l, a)
     IN /\ ScopeIn(l, a) # {}
        /\ IF Rule("revoke-agents-that-it-changed")
           THEN \E n \in sets : l[n].author = t
           ELSE l[CHOOSE n \in sets : \A m \in sets : n <= m].author = t}

\* `n` is the head at which the person saw the list of agents.  A retry after a
\* lost race computes the list again.  Without the rule, it keeps the old list.
RevokeDevice(d, t, n) ==
  /\ AtHead(d)
  /\ Rule("recompute-agents-on-retry") => n = Len(log)
  /\ Changes < MaxChanges
  /\ t \in Members(log) \ {d}
  /\ AppendBy(d, [NoOp EXCEPT !.kind = "device_revoke", !.author = d, !.devices = {t},
                   !.agents = IF Rule("revoke-agents-of-revoked-device") THEN AgentsOf(Prefix(n), t) ELSE {}])
  /\ UNCHANGED <<outbox, branch, cli>>
  /\ PublishAll

----------------------------------------------------------------------------
(* The adversary: a stolen device and a hostile server *)

ThiefSetsAgent(t, a, scope) ==
  /\ t \in Members(log)
  /\ Changes < MaxChanges
  /\ MaySet(a, scope)
  /\ log' = Append(log, [NoOp EXCEPT !.kind = "agent_set", !.author = t, !.agents = {a}, !.scope = scope])
  /\ UNCHANGED <<known, outbox, branch, bundles, cli>>

\* The thief signs a bundle with an invented secret, and claims any position.
Forge(t, a, seq) ==
  /\ Cardinality({b \in bundles : Poison \in b.versions}) < MaxForged
  /\ seq \in 0..Len(log)
  /\ bundles' = bundles \union {Bundle(a, t, "server", seq, 0, {Poison})}
  /\ bundles' # bundles
  /\ UNCHANGED <<log, known, outbox, branch, cli>>

----------------------------------------------------------------------------
(* The command-line client of an honest agent that reads through the server *)

PublisherIsMember(b, chain) ==
  b.publisher \in Members(Prefix(IF Rule("check-publisher-at-head") THEN chain ELSE b.seq))

\* The client verifies more of the log.  It drops a bundle whose publisher is no
\* longer a member.
Advance(a, n) ==
  /\ n \in (cli[a].chain + 1)..Len(log)
  /\ LET drop == /\ cli[a].held # NoBundle /\ Rule("recheck-held-bundle")
                 /\ ~PublisherIsMember(cli[a].held, n)
     IN cli' = [cli EXCEPT ![a].chain = n,
                  ![a].held = IF drop THEN NoBundle ELSE @,
                  ![a].top = IF drop /\ ~Rule("position-outlives-bundle") THEN 0 ELSE @]
  /\ UNCHANGED <<log, known, outbox, branch, bundles>>

Accept(a, b) ==
  LET l == Prefix(cli[a].chain)
  IN /\ b.agent = a /\ b.source = "server" /\ b # cli[a].held
     /\ b.seq <= cli[a].chain
     /\ ScopeIn(l, a) # {}
     /\ b.seq >= Newest(SetsOf(l, a))
     /\ PublisherIsMember(b, cli[a].chain)
     /\ Rule("client-remembers-position") => b.seq >= cli[a].top
     /\ cli' = [cli EXCEPT ![a].held = b, ![a].top = b.seq,
                           ![a].best = IF b.seq > @ THEN b.seq ELSE @]
     /\ UNCHANGED <<log, known, outbox, branch, bundles>>

----------------------------------------------------------------------------

Init ==
  /\ log = <<>>
  /\ known = [d \in Honest |-> 0]
  /\ outbox = [d \in Honest |-> <<>>]
  /\ branch = [d \in Honest |-> <<>>]
  /\ bundles = {}
  /\ cli = [a \in Agents |-> [chain |-> 0, held |-> NoBundle, top |-> 0, best |-> 0]]

Next ==
  \/ \E d \in Honest :
       \/ \E i \in Items : Edit(d, i)
       \/ Send(d)
       \/ \E n \in 1..Len(log) : Fetch(d, n)
       \/ \E a \in Agents, scope \in Scopes : SetAgent(d, a, scope)
       \/ \E a \in Agents : RevokeAgent(d, a)
       \/ \E t \in Devices, n \in 0..Len(log) : RevokeDevice(d, t, n)
       \/ SendOnFork(d)
  \/ \E t \in Thieves, a \in Agents :
       \/ \E scope \in Scopes : ThiefSetsAgent(t, a, scope)
       \/ \E seq \in 0..Len(log) : Forge(t, a, seq)
  \/ MaxForged > 0 /\ \E a \in Agents :
       \/ \E n \in 1..Len(log) : Advance(a, n)
       \/ \E b \in bundles : Accept(a, b)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
(* Properties.  They use the log and the ghost `knew`, never a client rule. *)

TypeOK ==
  /\ \A d \in Honest : known[d] \in 0..Len(log)
  /\ \A a \in Agents : cli[a].chain \in 0..Len(log)
  /\ Edits <= MaxEdits /\ Changes <= MaxChanges

\* AG-INV-1.  Whoever holds an agent's key and every file and message can read
\* only items that some agent_set gave to this agent.
ScopeIsEnforced ==
  \A a \in Agents : \A v \in Readable(a) \ {Poison} :
    \E n \in SetsOf(log, a) : v.item \in log[n].scope

\* AG-INV-2.  No version that enters the log after an agent's revocation is ever
\* readable for it.  The position of a version on another branch is -1, so
\* this says nothing about a fork.  NoForkedRead shows that limit.
RevocationEndsReading ==
  \A a \in Agents : \A n \in DOMAIN log :
    (log[n].kind \in {"agent_revoke", "device_revoke"} /\ a \in log[n].agents) =>
      \A v \in Readable(a) \ {Poison} : PositionOf(v) <= n

\* AG-INV-3.  The same for an item that leaves the scope: each readable version
\* was still in scope at some point at or after it entered the log.
NarrowingEndsReading ==
  \A a \in Agents : \A v \in Readable(a) \ {Poison} :
    PositionOf(v) >= 0 =>
      \E n \in PositionOf(v)..Len(log) : v.item \in ScopeIn(Prefix(n), a)

\* AG-INV-4.  With a local store, an unsent edit can reach an agent that another
\* device has revoked.  The publisher never knew of the revocation.
SealedOnlyWithinKnownScope ==
  \A b \in bundles : b.publisher \in Honest =>
    \A v \in b.versions : v.item \in ScopeIn(Prefix(b.knew), b.agent)

\* AG-INV-5.  A stolen device leaves no agent behind that reads later versions.
StolenDeviceLeavesNoAgent ==
  \A n \in DOMAIN log : \A t \in log[n].devices :
    \A a \in Agents :
      (\E m \in SetsOf(log, a) : m < n /\ log[m].author = t) =>
        \A v \in Readable(a) \ {Poison} : PositionOf(v) <= n

\* AG-INV-6.  A client never uses a bundle by a device that its log revoked.
HeldBundleIsFromMember ==
  \A a \in Agents : cli[a].held # NoBundle =>
    cli[a].held.publisher \in Members(Prefix(cli[a].chain))

\* AG-INV-7.  A client that keeps its state never accepts a bundle that is older
\* than one that it accepted before, also after it dropped that one.
NoBundleRollback ==
  [][\A a \in Agents :
       (cli'[a].held # cli[a].held /\ cli'[a].held # NoBundle) =>
         cli'[a].held.seq >= cli[a].best]_vars

----------------------------------------------------------------------------
(* States that a run must reach. *)

\* The accepted limit of the local store, see AG-INV-4.
NoLateLocalRead == RevocationEndsReading

\* The accepted limit of every untrusted server.  An edit that a person makes
\* after the revocation, on a device that the server put on its own branch, is
\* readable for the revoked agent.
NoForkedRead ==
  \A d \in Honest : \A n \in DOMAIN branch[d] : \A a \in Agents :
    (\E m \in 1..branch[d][n].at : log[m].kind = "agent_revoke" /\ a \in log[m].agents) =>
      branch[d][n].version \notin Readable(a)

\* A revoked agent can still read a version that is current after its revocation.
NoOldSecretStillCurrent ==
  \A a \in Agents : IsRevokedIn(log, a) =>
    \A i \in Items : CurrentIn(log, i) \notin Readable(a)

\* An agent reads a version that was written after the agent was added, while
\* another agent is revoked.  Without this, the rules could hold because nobody
\* reads anything.
NoReadAfterOtherRevocation ==
  ~\E a, other \in Agents :
     /\ a # other /\ IsRevokedIn(log, other) /\ ~IsRevokedIn(log, a)
     /\ \E v \in Readable(a) :
          \E n \in DOMAIN log : other \in log[n].agents
             /\ log[n].kind = "agent_revoke" /\ PositionOf(v) > n

\* An honest client accepts a bundle after a stolen device was revoked.
NoAcceptAfterTheft ==
  ~\E a \in Agents : cli[a].held # NoBundle /\ cli[a].held.publisher \in Honest
       /\ \E n \in 1..cli[a].chain : log[n].devices # {}

=============================================================================
