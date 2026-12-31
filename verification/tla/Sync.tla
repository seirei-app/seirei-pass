-------------------------------- MODULE Sync --------------------------------
(***************************************************************************)
(* The protocol of docs/specs/sync-protocol.md: devices, one server, and   *)
(* the network between them.                                               *)
(*                                                                         *)
(* Hashes and signatures are perfect.  An operation is a record that       *)
(* contains the previous operation, so two operations are equal exactly    *)
(* when their operation_hash is equal, and an operation commits to its     *)
(* whole history.                                                          *)
(*                                                                         *)
(* `sent` holds every operation that ever left a device.  It never         *)
(* shrinks, so it stands for a network that loses, repeats, delays, and    *)
(* reorders messages, and for a server that keeps everything it ever saw.  *)
(*                                                                         *)
(* A hostile server offers any device anything from `sent`, any older      *)
(* head, and any head statement that a device could have signed.  The      *)
(* model does not filter these offers.  Only the client's checks do.       *)
(***************************************************************************)
EXTENDS Merge

CONSTANTS
  Founders,         \* Members from the start.  They share one founding operation.
  Newcomers,        \* Devices that a member can enroll
  Restorers,        \* New devices that can restore the backup file
  Editors,          \* Devices whose user edits items
  Approvers,        \* Devices whose user adds and revokes devices
  Revocable,        \* Devices that a user can revoke
  Compromised,      \* Devices whose signing key the adversary also has
  Stolen,           \* Founders that only the adversary uses.  They run no client.
  Server,           \* "honest" or "hostile"
  Bodies,           \* What an edit can save: "content", "deleted", "oversized"
  ForgedKinds,      \* Kinds of operation that the adversary signs
  MaxEdits,         \* Bound on edits by all users together
  MaxApprovals,     \* Bound on approvals by all users together
  MaxForged,        \* Bound on operations that the adversary signs
  MaxRotations,     \* Bound on epoch_change operations that revoke nobody
  MaxLost,          \* Bound on lost devices
  FalseSigners,     \* Unknown devices in whose name the server invents statements
  StatementCap,     \* Statements above the head that a client keeps per known signer
  UnknownCap,       \* Statements that a client keeps for all unknown signers together
  Comparers,        \* Devices whose user compares them directly with another device
  FrozenReceives    \* Whether the hostile server also sends to a frozen client

VARIABLES
  dev,      \* The state of each device, see NewDevice
  sent,     \* Every operation that ever left a device
  server,   \* Honest server: the last operation of its log
  commits,  \* Honest server, ghost: every operation that it ever committed
  granted,  \* Ghost: every approval that a user ever gave
  backup    \* The backup file, or NoBackup

vars == <<dev, sent, server, commits, granted, backup>>

Devices == Founders \union Newcomers \union Restorers

\* Devices whose user can start a new log to leave a warning.  Only the NewLog configs
\* replace this definition.
Starters == {}

\* Agents that a user can create.  Only NewLogAgent.cfg replaces this definition.  Their
\* scopes, bundles, and revocations are in AgentAccess.tla.
Agents == {}

Min(a, b) == IF a < b THEN a ELSE b
Last(s) == s[Len(s)]
IsPrefix(s, t) == Len(s) <= Len(t) /\ \A i \in 1..Len(s) : s[i] = t[i]

----------------------------------------------------------------------------
(* Operations *)

NoOp == [seq |-> 0]
NoId == <<0, 0>>

NoVersion == [id |-> NoId, item |-> 0, stamp |-> <<0, 0>>, parents |-> {}, body |-> "none"]
BaseVersion == [NoVersion EXCEPT !.id = <<0, 1>>, !.item = 1, !.body = "content"]

FirstVault == 0

\* `target` holds the devices that the operation adds or revokes.  `enc` is the
\* epoch whose key encrypted the payload.  `approval` and `forged` are ghosts:
\* the approval that the user gave, and whether the adversary signed it.
Genesis(vault, author, members, version) ==
  [vault |-> vault, seq |-> 1, prev |-> NoOp, kind |-> "genesis",
   author |-> author, epoch |-> 1, enc |-> 1, target |-> members,
   change |-> version, approval |-> NoId, forged |-> FALSE]

\* The enrollment of the founders is over before the model starts, so their
\* genesis and device_add operations are one operation here.
Base == Genesis(FirstVault, CHOOSE d \in Founders : TRUE, Founders, BaseVersion)

\* The next operation after log l, by an author that follows the header rules.
NextOp(l, kind, author, target) ==
  [vault |-> Last(l).vault, seq |-> Len(l) + 1, prev |-> Last(l), kind |-> kind,
   author |-> author, target |-> target, enc |-> 0,
   epoch |-> IF kind = "epoch_change" THEN Last(l).epoch + 1 ELSE Last(l).epoch,
   change |-> NoVersion, approval |-> NoId, forged |-> FALSE]

RECURSIVE LogOf(_)
LogOf(o) == IF o = NoOp THEN <<>> ELSE Append(LogOf(o.prev), o)

\* An agent_set needs an approval and causes a notice, like a device change.
IsDeviceChange(o) ==
  o.kind \in {"device_add", "agent_set"} \/ (o.kind = "epoch_change" /\ o.target # {})

\* A payload from the adversary does not decrypt, so clients skip it.
IsReadable(o) == o.change # NoVersion

----------------------------------------------------------------------------
(* Membership and log validity.  The invariants use Added and Members. The *)
(* clients use MembersSeen and PassesValidity, which a run can break.      *)

Added(l) == UNION {o.target : o \in {p \in Range(l) : p.kind \in {"genesis", "device_add"}}}
Revoked(l) == UNION {o.target : o \in {p \in Range(l) : p.kind = "epoch_change"}}
\* A device_id never returns after its revocation, so the difference is enough.
Members(l) == Added(l) \ Revoked(l)

\* An agent is not a member.
AgentsIn(l) == UNION {o.target : o \in {p \in Range(l) : p.kind = "agent_set"}}

Epoch(l) == Last(l).epoch

MembersSeen(l) == IF Rule("revocation-removes-members") THEN Members(l) ELSE Added(l)

\* Log validity for the operation after log l, without the check of prev_hash.
PassesValidity(l, o) ==
  /\ o.vault = Last(l).vault
  /\ o.seq = Len(l) + 1
  /\ o.epoch = Epoch(l) + (IF o.kind = "epoch_change" THEN 1 ELSE 0)
  /\ Rule("author-is-member") => o.author \in MembersSeen(l)
  /\ CASE o.kind = "data" -> TRUE
       [] o.kind = "device_add" ->
            Cardinality(o.target) = 1 /\ o.target \intersect Added(l) = {}
       [] o.kind = "agent_set" -> Cardinality(o.target) = 1
       [] o.kind = "epoch_change" ->
            o.target \subseteq MembersSeen(l) /\ o.author \notin o.target
       [] OTHER -> FALSE

----------------------------------------------------------------------------
(* Devices *)

NoApproval == [id |-> NoId, by |-> 0, kind |-> "none", target |-> {}, remaining |-> {}]
NoArchive == [log |-> <<>>, unsent |-> <<>>]
NoBackup == [exists |-> FALSE, versions |-> <<>>, log |-> <<>>]
\* The open request of a direct comparison and its reply.  `seq` is the head in the request,
\* and `log` is what the reply commits to.
NoComparison == [peer |-> 0, seq |-> 0, log |-> <<>>]

\* All fields are durable except the two volatile ones.  VF-6 lets a client
\* change all durable fields in one atomic write, so each action is one write.
NewDevice ==
  [life |-> "out",          \* "out" before it joins, then "live", then maybe "lost"
   log |-> <<>>,            \* The verified log
   view |-> EmptyView,      \* The merged items
   status |-> "ok",         \* "ok" or "frozen".  ShowsCurrent splits "ok" further.
   kept |-> {},             \* Statements that it cannot check yet, and evidence of a fork
   unknownDropped |-> FALSE,  \* Whether it dropped a statement of an unknown signer, and
                            \* no dismissal covers that
   dismissed |-> {},        \* Statements in `kept` that the user dismissed
   outbox |-> <<>>,         \* Unsent changes, in order
   pending |-> NoOp,        \* The signed batch of a device change
   notices |-> {},          \* Device changes for which it stored a notice
   approval |-> NoApproval, \* Volatile
   replies |-> {},          \* Volatile: heads of the replies that it still accepts
   comparison |-> NoComparison,  \* Volatile: the direct comparison that its user started
   matched |-> {},          \* Devices whose comparison matched since the last new statement
                            \* of an unknown signer
   archive |-> NoArchive,   \* The log that a new log replaced, and its unsent versions
   \* The ghosts below record what happened to the device.  The actions of the user
   \* and of the server write them, and no client rule reads them.
   saved |-> {},            \* Each saved change: its id, its vault, its body, and what the
                            \* user edited
   chosen |-> {},           \* The ids of the versions that the user added from the archive
   own |-> {},              \* Every version of its old log and outbox when it left that log
   heard |-> {},            \* Commitments that it received and that its log does not contain
   dismissals |-> {}]       \* For each dismissal: whether this device had dropped a statement,
                            \* and which operations that it had heard of came from a branch on
                            \* which a device that its log had revoked signed something

IsLive(d) == dev[d].life = "live"
IsSyncing(d) == IsLive(d) /\ dev[d].status = "ok" /\ d \in MembersSeen(dev[d].log)

\* The logs that device e has or had.
LogsOf(e) == {dev[e].log, dev[e].archive.log} \ {<<>>}

Set(d, state) == dev' = [dev EXCEPT ![d] = state]

----------------------------------------------------------------------------
(* Statements that a client cannot check yet.  An entry of `kept` has the  *)
(* signer, the operation that the statement commits to, and whether the    *)
(* signature is right.  A client can tell that only when it knows the      *)
(* signer's key.  The signer of evidence is NoSigner.                      *)

NoSigner == 0

Entry(e, o, isSigned) == [from |-> e, op |-> o, signed |-> isSigned]

\* Who signed a checked statement matters only when the limit can be reached.
Signer(e) == IF StatementCap < 64 THEN e ELSE NoSigner

IsKnown(l, e) == e = NoSigner \/ e \in Added(l)

\* Which of these statements by one device fit.  A correct device signs one
\* history, so a match at the highest seq also proves all the others.
Fitting(statements) ==
  IF Cardinality(statements) <= StatementCap THEN statements
  ELSE {k \in statements :
          \/ /\ Cardinality({j \in statements : j.op.seq < k.op.seq}) < StatementCap - 1
             /\ Rule("keep-lowest-statements")
          \/ \A j \in statements : j.op.seq <= k.op.seq}

\* What remains of these entries when the client has log l.  It now checks each
\* signature whose key it knows, and drops the statements that match its log.
Remaining(l, entries) ==
  LET named == {IF IsKnown(l, k.from) THEN [k EXCEPT !.from = Signer(@)] ELSE k : k \in entries}
      open == {k \in named : IsKnown(l, k.from) =>
                 /\ k.op \notin Range(l)
                 /\ k.signed \/ ~Rule("discard-wrong-signatures")}
      isLimited(k) == k.from # NoSigner /\ IsKnown(l, k.from)
  IN {k \in open : ~isLimited(k)}
     \union UNION {Fitting({k \in open : k.from = e}) :
                     e \in {k.from : k \in {j \in open : isLimited(j)}}}

\* Every entry whose signature the client verified, as evidence that it never drops.
AsEvidence(l, entries) ==
  {IF IsKnown(l, k.from) THEN [k EXCEPT !.from = NoSigner] ELSE k : k \in entries}

\* The commitments that the client can compare with log l.
KeptOps(l, s) ==
  {k.op : k \in {j \in s.kept :
     IF IsKnown(l, j.from) THEN j.signed \/ ~Rule("discard-wrong-signatures")
     ELSE ~Rule("check-signature-first")}}

\* A dismissal has no effect any more when the log has added the signer.
IsDismissed(s, k) ==
  /\ ~IsKnown(s.log, k.from)
  /\ IF Rule("dismiss-statements-not-signers") THEN k \in s.dismissed
     ELSE \E j \in s.dismissed : j.from = k.from

\* The status Current.  Without it, a client that is not frozen is Incomplete.
ShowsCurrent(s) ==
  /\ s.status = "ok"
  /\ ~s.unknownDropped
  /\ IF Rule("warn-about-unknown-signers") THEN \A k \in s.kept : IsDismissed(s, k)
     ELSE \A k \in s.kept : ~IsKnown(s.log, k.from)

----------------------------------------------------------------------------

\* The clock of a device is the greatest timestamp that it knows.
Clock(s) ==
  LET stamps == {o.change.stamp : o \in Range(s.log)}
                \union {c.version.stamp : c \in Range(s.outbox)}
  IN CHOOSE t \in stamps : \A u \in stamps : ~After(u, t)

OutboxVersions(s) == [i \in DOMAIN s.outbox |-> s.outbox[i].version]

\* What the user sees: the merged log with the unsent changes on top.
LocalView(s) == MergeAll(s.view, OutboxVersions(s))

\* Whether approval a still covers its change on log l.
StillSameChange(l, a) ==
  /\ a.by \in MembersSeen(l)
  /\ IF a.kind = "device_add"
     THEN a.target \intersect Added(l) = {}
     ELSE IF a.kind = "agent_set"
     THEN a.target \intersect AgentsIn(l) = {}
     ELSE /\ a.target \subseteq MembersSeen(l)
          /\ Rule("approval-covers-one-change") => MembersSeen(l) \ a.target = a.remaining

\* The state of device d after its verified log grew by operation o.  Without
\* the rule "notice-in-same-write", a crash comes before the later write.
Extended(d, s, o) ==
  LET l == Append(s.log, o)
      madeHere == o.author = d /\ ~o.forged
  IN [s EXCEPT
        !.log = l,
        !.view = IF IsReadable(o) THEN MergeVersion(@, o.change) ELSE @,
        !.kept = Remaining(l, @),
        !.outbox = IF Rule("drop-logged-changes")
                   THEN SelectSeq(@, LAMBDA c : c.version.id # o.change.id)
                   ELSE @,
        \* The batch is now in the log, or the head moved and it is stale.
        !.pending = NoOp,
        !.approval = IF @ # NoApproval /\ o.approval # @.id /\ StillSameChange(l, @)
                     THEN @ ELSE NoApproval,
        !.notices = IF /\ IsDeviceChange(o) /\ ~madeHere
                       /\ Rule("notice-in-same-write")
                    THEN @ \union {o} ELSE @]

\* The state after a rollback, a fork, or an invalid log.
Frozen(s, evidence) ==
  [s EXCEPT !.status = "frozen",
            !.kept = AsEvidence(s.log, @) \union {Entry(NoSigner, o, TRUE) : o \in evidence},
            !.replies = {}, !.comparison = NoComparison, !.matched = {}]

\* The client can compare two commitments only when they have the same seq.  The
\* operation can add the signer of a statement about an earlier seq.
ContradictsKept(s, o) ==
  LET l == Append(s.log, o)
      first == IF Rule("compare-earlier-statements") THEN 1 ELSE Len(l)
  IN \E k \in KeptOps(l, s) : k.seq \in first..Len(l) /\ l[k.seq] # k

\* A client checks the next operation before it applies it.  A frozen client applies
\* nothing.  A reply that freezes the client and has more operations is two steps.
Received(d, s, o) ==
  LET linked == Rule("check-prev-hash") => o.prev = Last(s.log)
      valid == PassesValidity(s.log, o)
      \* An operation commits to its own hash and to its prev_hash.  An invalid
      \* operation on the client's own head is in no valid log, so it proves nothing.
      commitments == IF o.vault # Last(s.log).vault \/ (o.prev = Last(s.log) /\ ~valid)
                     THEN {} ELSE {o, o.prev} \ {NoOp}
  IN IF s.status = "frozen"
     THEN IF Rule("keep-unapplied-operations") THEN Frozen(s, commitments \ Range(s.log)) ELSE s
     ELSE IF linked /\ valid /\ ~ContradictsKept(s, o)
     THEN Extended(d, s, o)
     ELSE IF Rule("freeze-on-bad-operation") THEN Frozen(s, commitments \ Range(s.log)) ELSE s

----------------------------------------------------------------------------
(* The user and the local device.  All of this works without a server. *)

SavedChanges == UNION {dev[d].saved : d \in Devices}

\* The user of d edits item 1.  `parents` is one version that the user sees, or
\* all of them, which resolves a conflict.  An unsent version that is too large
\* leaves the outbox, and the new version takes over its parents.
Edit(d, body, parents) ==
  LET s == dev[d]
      id == <<d, Cardinality(s.saved) + 1>>
      large == {v \in Range(OutboxVersions(s)) : v.id \in parents /\
                 (Rule("replace-only-oversized") => v.body = "oversized")}
      version ==
        [id |-> id, item |-> 1, body |-> body,
         stamp |-> Tick(Clock(s), 0, 0, MaxEdits + 1),
         parents |-> (parents \ {v.id : v \in large})
                       \union UNION {v.parents : v \in large}]
      \* With this rule removed, the client encrypts a change once, when it saves it.
      entry == [version |-> version,
                enc |-> IF Rule("encrypt-again") THEN 0 ELSE Epoch(s.log)]
  IN /\ IsLive(d) /\ Cardinality(SavedChanges) < MaxEdits
     /\ Set(d, [s EXCEPT
          !.saved = @ \union {[id |-> id, vault |-> Last(s.log).vault, body |-> body,
                               edited |-> parents]},
          !.outbox = Append(SelectSeq(@, LAMBDA c : c.version \notin large), entry),
          !.view = IF Rule("merge-own-from-log") THEN @ ELSE MergeVersion(@, version)])
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

EditSome(d) ==
  LET seen == {v.id : v \in LocalView(dev[d]).current}
  IN \E body \in Bodies, parents \in {{id} : id \in seen} \union {seen} :
       Edit(d, body, parents)

\* Signing, storing, and sending a data operation are one step.  A stored batch
\* that was not sent equals an unsigned change, because it is built from the
\* log and the outbox alone and becomes stale when the log grows.
SendChange(d) ==
  LET s == dev[d]
      fits == SelectSeq(s.outbox, LAMBDA c : c.version.body # "oversized")
      ready == IF Rule("send-past-oversized") \/ fits = <<>> \/ fits[1] = s.outbox[1]
               THEN fits ELSE <<>>
      o == [NextOp(s.log, "data", d, {}) EXCEPT
              !.change = Head(ready).version,
              !.enc = IF Rule("encrypt-again") THEN Epoch(s.log) ELSE Head(ready).enc]
  IN /\ IsSyncing(d) /\ ready # <<>> /\ s.pending = NoOp
     /\ o \notin sent
     /\ Rule("sign-again") \/ \A p \in sent : p.change.id # o.change.id
     /\ sent' = sent \union {o}
     /\ UNCHANGED <<dev, server, commits, granted, backup>>

\* Whether x can enroll in log l: a new device, or one that still has another log.
CanEnter(x, l) ==
  \/ x \in Newcomers /\ dev[x].life = "out"
  \/ IsLive(x) /\ dev[x].archive = NoArchive /\ Last(dev[x].log).vault # Last(l).vault

\* The user of d sees the exact change, enters the master password, and d signs
\* and stores the operation.  A crash between the approval and the signature
\* leaves no trace, so it needs no step of its own.
Approve(d, kind, target) ==
  LET s == dev[d]
      members == MembersSeen(s.log)
      asked == Rule("require-approval")
      a == [id |-> <<d, Cardinality({g \in granted : g.by = d}) + 1>>, by |-> d,
            kind |-> kind, target |-> target,
            remaining |-> IF kind = "epoch_change" THEN members \ target ELSE {}]
      o == [NextOp(s.log, kind, d, target) EXCEPT
              !.approval = IF asked THEN a.id ELSE NoId]
  IN /\ IsSyncing(d) /\ s.pending = NoOp /\ s.approval = NoApproval
     /\ Cardinality(granted) < MaxApprovals
     /\ \/ /\ kind = "device_add"
           /\ ShowsCurrent(s)
           /\ \E x \in Devices : target = {x} /\ CanEnter(x, s.log)
           /\ target \intersect Added(s.log) = {}
        \/ /\ kind = "epoch_change"
           /\ \E x \in Revocable \ {d} : target = {x}
           /\ target \subseteq members
        \* A new agent has a new key, so its ID is in no log yet.
        \/ /\ kind = "agent_set"
           /\ ShowsCurrent(s)
           /\ \A e \in Devices : \A l \in LogsOf(e) : target \intersect AgentsIn(l) = {}
     /\ Set(d, [s EXCEPT !.pending = o, !.approval = IF asked THEN a ELSE @])
     /\ granted' = IF asked THEN granted \union {a} ELSE granted
     /\ UNCHANGED <<sent, server, commits, backup>>

ApproveSome(d) ==
  \/ \E x \in Agents : Approve(d, "agent_set", {x})
  \/ \E kind \in {"device_add", "epoch_change"}, x \in Devices :
    Approve(d, kind, {x})

\* The first time and every retry send the same stored bytes.
SendBatch(d) ==
  LET s == dev[d]
  IN /\ IsSyncing(d) /\ s.pending # NoOp /\ s.pending \notin sent
     /\ sent' = sent \union {s.pending}
     /\ UNCHANGED <<dev, server, commits, granted, backup>>

\* After the head moved, the same change needs no new approval.  Extended has
\* already dropped an approval that no longer fits.
SignAgain(d) ==
  LET s == dev[d]
      a == s.approval
      o == [NextOp(s.log, a.kind, d, a.target) EXCEPT !.approval = a.id]
  IN /\ IsSyncing(d) /\ a # NoApproval /\ s.pending = NoOp
     /\ Set(d, [s EXCEPT !.pending = o])
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* A batch that may have been sent stays until the log shows its fate.
Cancel(d) ==
  LET s == dev[d]
      after == [s EXCEPT !.approval = NoApproval,
                         !.pending = IF @ \in sent THEN @ ELSE NoOp]
  IN /\ IsLive(d) /\ after # s
     /\ Set(d, after)
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* The app stops at any point between two writes and starts again.
Crash(d) ==
  LET s == dev[d]
      after == [s EXCEPT !.approval = NoApproval, !.replies = {},
                         !.comparison = NoComparison,
                         !.outbox = IF Rule("store-before-use") THEN @ ELSE <<>>]
  IN /\ IsLive(d) /\ after # s
     /\ Set(d, after)
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* An epoch_change that revokes nobody needs no approval and causes no notice.
Rotate(d) ==
  LET o == NextOp(dev[d].log, "epoch_change", d, {})
  IN /\ IsSyncing(d) /\ dev[d].pending = NoOp
     /\ Cardinality({p \in sent : p.kind = "epoch_change" /\ p.target = {} /\ ~p.forged})
          < MaxRotations
     /\ sent' = sent \union {o}
     /\ UNCHANGED <<dev, server, commits, granted, backup>>

----------------------------------------------------------------------------
(* Enrollment, loss, and recovery *)

\* The position at which e became a member of its own log l.
JoinedLogAt(e, l) ==
  CHOOSE i \in DOMAIN l : l[i].kind \in {"genesis", "device_add"} /\ e \in l[i].target

JoinedAt(e) == JoinedLogAt(e, dev[e].log)

Changes(l) == SelectSeq([i \in DOMAIN l |-> l[i].change], LAMBDA v : v # NoVersion)

\* What a device that leaves its log keeps of it.  A device without a log has nothing to keep.
ArchiveOf(s) == [log |-> s.log, unsent |-> OutboxVersions(s)]

\* The ghost `own` of a device that leaves its log in state s.
OwnVersions(s) == Range(Changes(s.log)) \union Range(OutboxVersions(s))

\* Every version in an archive, parents first.
ArchivedVersions(archive) == Changes(archive.log) \o archive.unsent

Unsent(versions) == [i \in DOMAIN versions |-> [version |-> versions[i], enc |-> 1]]

\* The state of a device that starts a log of its own, with these versions to send.
StartedLog(genesis, versions) ==
  [NewDevice EXCEPT !.life = "live", !.log = <<genesis>>, !.outbox = Unsent(versions)]

\* Steps 6 to 9 of an enrollment.  The reply names the head at the device_add
\* operation that approver a signed, and x starts with the log up to there.  If x still has
\* the log that this one replaced, the same write moves it to the archive.  Nothing of the
\* archive enters the new log until the user of x chooses it.
Join(x, a) ==
  /\ IsSyncing(a) /\ CanEnter(x, dev[a].log) /\ x \in MembersSeen(dev[a].log)
  /\ \E i \in DOMAIN dev[a].log :
       LET o == dev[a].log[i]
           l == SubSeq(dev[a].log, 1, i)
           archive == ArchiveOf(dev[x])
           missing == SelectSeq(ArchivedVersions(archive),
                                LAMBDA v : \A c \in Range(l) : c.change.id # v.id)
       IN /\ o.kind = "device_add" /\ o.target = {x} /\ o.author = a /\ ~o.forged
          /\ Set(x, [NewDevice EXCEPT
                       !.life = "live", !.log = l,
                       !.view = MergeAll(EmptyView, Changes(l)),
                       !.saved = dev[x].saved, !.own = OwnVersions(dev[x]),
                       !.archive = IF Rule("archive-on-enrollment") THEN archive ELSE NoArchive,
                       !.outbox = IF Rule("ask-before-adding") THEN <<>> ELSE Unsent(missing)])
  /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* The log of a lost device stays, because the server can still deliver the
\* statements that it published.
Lose(d) ==
  /\ IsLive(d)
  /\ Cardinality({e \in Devices \ Stolen : dev[e].life = "lost"}) < MaxLost
  /\ Set(d, [NewDevice EXCEPT !.life = "lost", !.log = dev[d].log, !.saved = dev[d].saved,
                               !.archive = dev[d].archive, !.own = dev[d].own,
                               !.chosen = dev[d].chosen])
  /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* The app writes one backup file, at any time.  VF-8 keeps the sync state out
\* of it.  With this rule removed, the file also holds the log.
WriteBackup(d) ==
  LET s == dev[d]
      logged == SelectSeq(Changes(s.log), LAMBDA v : v \in s.view.current)
  IN /\ Restorers # {} /\ IsLive(d) /\ ~backup.exists
     /\ backup' = [exists |-> TRUE, versions |-> logged \o OutboxVersions(s),
                   log |-> IF Rule("restore-starts-new-log") THEN <<>> ELSE s.log]
     /\ UNCHANGED <<dev, sent, server, commits, granted>>

\* After every device is lost, r opens the backup file and starts a new vault.
Restore(r) ==
  LET started == StartedLog(Genesis(r, r, {r}, NoVersion), backup.versions)
      s == IF Rule("restore-starts-new-log") THEN started ELSE [started EXCEPT !.log = backup.log]
  IN /\ dev[r].life = "out" /\ backup.exists
     /\ \A d \in Devices : ~IsLive(d)
     /\ Set(r, s)
     /\ sent' = sent \union {Last(s.log)}
     /\ UNCHANGED <<server, commits, granted, backup>>

----------------------------------------------------------------------------
(* The adversary's signing key *)

\* The holder of a stolen key signs on top of any operation that it ever saw.
\* The server cooperates, so that is every operation in `sent`.  The model
\* leaves out false head statements, which can only freeze a client, and forged
\* change sets that decrypt, because a member may write any item.
Forge(x, base, kind, target) ==
  LET o == [NextOp(LogOf(base), kind, x, target) EXCEPT !.forged = TRUE]
  IN /\ Cardinality({p \in sent : p.forged}) < MaxForged
     /\ sent' = sent \union {o}
     /\ UNCHANGED <<dev, server, commits, granted, backup>>

ForgeSome ==
  \E x \in Compromised, base \in sent \union {Base}, kind \in ForgedKinds :
    \E target \in IF kind = "data" THEN {{}}
                  ELSE {{y} : y \in (Founders \union Newcomers) \ {x}} :
      Forge(x, base, kind, target)

----------------------------------------------------------------------------
(* The hostile server *)

\* The state of d after it received commitments and its client moved to state s.
\* The server records them here, so a wrong client cannot hide what it received.
\* `room` says whether the specification makes the client keep the statement.  It
\* loses its room when enough lower ones and a higher one by the same device exist.
\* This does not use the operators of the client, which a run can break.
SetAfterReceiving(d, s, received) ==
  LET l == s.log
      named == {IF IsKnown(l, h.from) THEN [h EXCEPT !.from = Signer(@)] ELSE h :
                  h \in dev[d].heard \union received}
      open == {h \in named : IsKnown(l, h.from) => h.signed /\ h.op \notin Range(l)}
      isCrowdedOut(h) ==
        /\ h.from # NoSigner /\ IsKnown(l, h.from)
        /\ LET others == {i \in open : i.from = h.from /\ i.room}
           IN /\ Cardinality({i \in others : i.op.seq < h.op.seq}) >= StatementCap - 1
              /\ \E i \in others : i.op.seq > h.op.seq
  IN Set(d, [s EXCEPT !.heard = {[h EXCEPT !.room = @ /\ ~isCrowdedOut(h)] : h \in open}])

\* What d receives with operation o.  An operation commits to its own hash and to
\* its prev_hash.  INV-2 is about one log, so an operation of another vault says
\* nothing about it.
CommitmentsOf(d, o) ==
  IF o.vault # Last(dev[d].log).vault THEN {}
  ELSE {[from |-> NoSigner, op |-> p, signed |-> TRUE, room |-> TRUE] : p \in {o, o.prev} \ {NoOp}}

\* A client that is not frozen receives.  A frozen one fetches to test the ways to
\* continue.
IsReceiving(d) ==
  \/ IsSyncing(d)
  \/ FrozenReceives /\ IsLive(d) /\ dev[d].status = "frozen" /\ d \in MembersSeen(dev[d].log)

\* The next page of a reply starts with operation o.
DeliverOperation(d, o) ==
  /\ Server = "hostile" /\ IsReceiving(d)
  /\ SetAfterReceiving(d, Received(d, dev[d], o), CommitmentsOf(d, o))
  /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* The reply claims a head that its operations do not reach.  The client uses the
\* operations anyway, as in DeliverOperation.  Without that rule, it forgets them.
DiscardOperation(d, o) ==
  /\ Server = "hostile" /\ IsSyncing(d) /\ ~Rule("use-bad-responses")
  /\ Received(d, dev[d], o).status = "ok"
  /\ SetAfterReceiving(d, dev[d], CommitmentsOf(d, o))
  /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* The server claims a head with a lower seq than the verified head.
ClaimOlderHead(d, seq) ==
  LET s == dev[d]
  IN /\ Server = "hostile" /\ IsSyncing(d)
     /\ Set(d, IF Rule("accept-only-extensions") THEN Frozen(s, {})
               ELSE [s EXCEPT !.log = SubSeq(@, 1, seq)])
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* Device e signed a statement for every head that it verified since it joined, also in the
\* log that it left.
Statements(e) ==
  UNION {{l[i] : i \in JoinedLogAt(e, l)..Len(l)} : l \in LogsOf(e)}

\* The statements of unknown signers among these entries.
Unknown(l, entries) == {k \in entries : ~IsKnown(l, k.from)}

\* The client's own check of statements that arrive together.  Only a reply of the
\* honest server has more than one, and no run gives it too little room.
ReceivedStatements(s, arrived) ==
  LET l == s.log
      known == {[k EXCEPT !.from = Signer(@)] :
                  k \in {i \in arrived \ Unknown(l, arrived) :
                           /\ i.signed
                           /\ i.from \in MembersSeen(l) \/ Rule("check-revoked-signers")}}
      above == {k \in known : k.op.seq > Len(l)}
      wrong == {k.op : k \in {i \in known \ above : l[i.op.seq] # i.op}}
      isFull(k) == Cardinality({j \in s.kept : j.from = k.from}) >= StatementCap
      isCopy(k) == \E j \in s.kept :
        /\ j.from = k.from /\ j.op = k.op
        /\ Rule("compare-signatures-of-copies") => j.signed = k.signed
      new == IF Rule("keep-unknown-signers") THEN {k \in Unknown(l, arrived) : ~isCopy(k)} ELSE {}
      hasRoom == Cardinality(Unknown(l, s.kept) \union new) <= UnknownCap
      stored == (IF hasRoom THEN new ELSE {})
                \union (IF ~Rule("keep-statements-above-head") THEN {}
                        ELSE IF Rule("keep-highest-statement") THEN above
                        ELSE {k \in above : ~isFull(k)})
      drops == new # {} /\ ~hasRoom
      \* Matches from before a new statement say nothing about it.
      restarts == \/ new # {} /\ hasRoom /\ Rule("restart-after-new-statement")
                  \/ drops /\ Rule("restart-after-drop")
  IN IF wrong # {} /\ Rule("compare-statements-with-log") THEN Frozen(s, wrong)
     ELSE [s EXCEPT !.kept = Remaining(l, @ \union stored),
                    !.unknownDropped = @ \/ (drops /\ Rule("remember-dropped-unknown")),
                    !.comparison = IF restarts THEN NoComparison ELSE @,
                    !.matched = IF restarts THEN {} ELSE @]

DeliverStatement(d, e, o, isSigned) ==
  LET s == dev[d]
      from == IF IsKnown(s.log, e) THEN Signer(e) ELSE e
      isRecorded == \E h \in s.heard : h.from = from /\ h.op = o /\ h.signed = isSigned
      hasRoom ==
        \/ IsKnown(s.log, e)
        \/ Cardinality({h \in Unknown(s.log, s.heard) : h.room}) < UnknownCap
  IN /\ IsReceiving(d) /\ o.vault = Last(s.log).vault
     /\ SetAfterReceiving(d, ReceivedStatements(s, {Entry(e, o, isSigned)}),
          IF isRecorded THEN {}
          ELSE {[from |-> from, op |-> o, signed |-> isSigned, room |-> hasRoom]})
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* The user lets a frozen client continue.  A new fetch extends its log, or the
\* client restored the log of the server.  In both cases, nothing that the client
\* verified contradicts its log or another verified commitment.
Resume(d) ==
  LET s == dev[d]
      known == KeptOps(s.log, s) \union Range(s.log)
  IN /\ IsLive(d) /\ s.status = "frozen"
     /\ Rule("evidence-keeps-frozen") => \A a, b \in known : a.seq = b.seq => a = b
     /\ Set(d, [s EXCEPT !.status = "ok"])
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

ClaimSomeOlderHead(d) == \E seq \in 1..(Len(dev[d].log) - 1) : ClaimOlderHead(d, seq)
DeliverSomeStatement(d, e) ==
  /\ Server = "hostile"
  /\ \E o \in Statements(e) \ Range(dev[d].log) : DeliverStatement(d, e, o, TRUE)

\* A hostile server copies a real statement and changes the signature.  A server that
\* is only faulty keeps the log correctly, and invents a statement about any operation.
\* It does so only while the client has no other statement of this unknown signer.  The
\* content of a wrong statement by a device that has not joined does not matter.
InventStatement(d) ==
  \E e \in FalseSigners \ Added(dev[d].log) :
    /\ \A h \in dev[d].heard : h.from # e
    /\ \E o \in IF Server = "honest" THEN sent
                ELSE IF e \notin Devices \/ dev[e].life = "out" THEN {Base} ELSE Statements(e) :
         DeliverStatement(d, e, o, FALSE)

\* Which devices receive statements and rollbacks.  In a run with comparisons, only the
\* warnings of the comparing device matter.  Each of these messages can only stop another
\* device, and for the comparing one that equals a device that receives nothing more.
Targets == IF Comparers = {} THEN Devices ELSE Comparers

\* An operation of another vault can only freeze a client, so the same holds for it.
DeliverSomeOperation(d) ==
  /\ IsLive(d)
  /\ \E o \in {p \in sent : d \in Targets \/ p.vault = Last(dev[d].log).vault} :
       DeliverOperation(d, o) \/ DiscardOperation(d, o)

HostileServer ==
  \/ \E d \in Devices : DeliverSomeOperation(d) \/ Resume(d)
  \* A bound, not a rule: after a new log, the server only offers operations and invents
  \* statements.  The other runs check the rest, which is the same in every log.
  \/ \E d \in {e \in Targets : dev[e].archive = NoArchive} :
       \/ ClaimSomeOlderHead(d)
       \/ \E e \in Devices \ {d} : DeliverSomeStatement(d, e)

----------------------------------------------------------------------------
(* The direct comparison.  The user carries a signed request from d to p and a signed *)
(* reply back.  The server has no part in it.                                         *)

\* A bound for each device, not a rule.  A large config sets a lower one.
MaxDismissals == 2

\* What d has not resolved yet about unknown signers.
Undismissed(s) == {k \in Unknown(s.log, s.kept) : ~IsDismissed(s, k)}

HasWarning(s) == Undismissed(s) # {} \/ s.unknownDropped

\* The logs that the reply of p can commit to.  A nonce makes p sign its log of now.
\* Without it, any earlier reply of p passes.  Without a check of the signer, someone else
\* can claim a match in the name of p.  A device that knows of its own revocation does not
\* reply, a lost one cannot, and one that left this log does not.
RepliesOf(p, l) ==
  (IF Rule("check-signer-of-reply") THEN {} ELSE {l})
  \union
  (IF ~IsLive(p) \/ p \notin MembersSeen(dev[p].log) \/ Last(dev[p].log).vault # Last(l).vault
   THEN {}
   ELSE IF Rule("compare-with-fresh-reply") THEN {dev[p].log}
   ELSE {SubSeq(dev[p].log, 1, i) : i \in JoinedAt(p)..Len(dev[p].log)})

\* d makes the request, and p signs the reply.  A new statement that reaches d between the
\* two would close the request, so one step gives the server no less.  A comparison without
\* a warning only delivers statements of p, which the server can do as well.
Compare(d, p) ==
  LET s == dev[d]
  IN /\ IsSyncing(d) /\ s.comparison = NoComparison /\ p \notin s.matched
     /\ HasWarning(s)
     /\ Cardinality(s.dismissals) < MaxDismissals
     /\ \E l \in RepliesOf(p, s.log) :
          Set(d, [s EXCEPT !.comparison = [peer |-> p, seq |-> Len(s.log), log |-> l]])
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* d reads the reply.  Its head statement and the hash at the common seq count like
\* statements from the server, so a different hash freezes d.  If p is ahead, d keeps its
\* head, and p does not count as matched.
ReadReply(d) ==
  LET s == dev[d]
      c == s.comparison
      carried == {Last(c.log), c.log[Min(c.seq, Len(c.log))]}
      used == IF Rule("compare-common-seq") THEN carried ELSE {Last(c.log)}
      read == ReceivedStatements([s EXCEPT !.comparison = NoComparison],
                                 {Entry(c.peer, o, TRUE) : o \in used})
      isAhead == Len(c.log) > Len(s.log)
      after == IF read.status = "frozen" \/ (isAhead /\ Rule("match-only-when-not-behind"))
               THEN read ELSE [read EXCEPT !.matched = @ \union {c.peer}]
  IN /\ IsSyncing(d) /\ c # NoComparison
     /\ SetAfterReceiving(d, after,
          {[from |-> Signer(c.peer), op |-> o, signed |-> TRUE, room |-> TRUE] : o \in carried})
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* Which members have to match before a dismissal is decided when the user dismisses.  The
\* removed rule "compare-with-every-member" is the earlier rule, in which one is enough.
CanDismiss(d) ==
  LET s == dev[d]
      others == (MembersSeen(s.log) \ {d})
                  \intersect IF Rule("new-member-needs-match") THEN Devices ELSE Founders
  IN \/ ~Rule("compare-before-dismissal")
     \/ /\ s.matched \intersect others # {} \/ ~Rule("compare-with-someone")
        /\ others \subseteq s.matched \/ ~Rule("compare-with-every-member")

Dismiss(d) ==
  LET s == dev[d]
      isByRevoked(h) == \E o \in Range(LogOf(h.op)) \ Range(s.log) : o.author \in Revoked(s.log)
      ghost == [dropped |-> s.unknownDropped,
                byRevoked |-> {h.op : h \in {i \in s.heard : isByRevoked(i)}}]
  IN /\ IsSyncing(d) /\ HasWarning(s) /\ CanDismiss(d)
     /\ Cardinality(s.dismissals) < MaxDismissals
     /\ Set(d, [s EXCEPT
          !.dismissed = @ \union Undismissed(s),
          !.kept = IF Rule("keep-dismissed-statements") THEN @ ELSE @ \ Undismissed(s),
          !.unknownDropped = FALSE, !.matched = {}, !.comparison = NoComparison,
          !.dismissals = @ \union {ghost}])
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

CompareSome(d) == \E p \in MembersSeen(dev[d].log) \ {d} : Compare(d, p)

----------------------------------------------------------------------------
(* A new log that replaces the log of a device that still works *)

\* The versions of operations that d received and did not apply, and of their histories.
OtherBranches(s) ==
  UNION {{p.change : p \in Range(LogOf(k.op))} : k \in s.kept}
    \ ({NoVersion} \union Range(Changes(s.log)))

\* The user of d leaves a log in which d does not show Current, or that revoked d.
\* The master password is entered here, for exactly this change.  The new log starts with
\* every version of the old verified log and of the outbox.  One atomic write creates the new
\* vault and closes the old one.  No other device and no server takes part.
StartNewLog(d) ==
  LET s == dev[d]
      asked == Rule("approve-new-log")
      a == [id |-> <<d, Cardinality({g \in granted : g.by = d}) + 1>>, by |-> d,
            kind |-> "genesis", target |-> {d}, remaining |-> {}]
      vault == IF Rule("new-vault-id") THEN d ELSE Last(s.log).vault
      genesis == [Genesis(vault, d, {d}, NoVersion) EXCEPT
                    !.approval = IF asked THEN a.id ELSE NoId]
      copied == Changes(s.log)
                  \o (IF Rule("copy-unsent-changes") THEN OutboxVersions(s) ELSE <<>>)
      kept == IF Rule("copy-whole-versions") THEN copied
              ELSE [i \in DOMAIN copied |-> [copied[i] EXCEPT !.parents = {}]]
      absorbed == IF Rule("copy-only-own-versions") THEN {<<>>}
                  ELSE {<<v>> : v \in OtherBranches(s)}
  IN /\ d \in Starters /\ IsLive(d) /\ s.archive = NoArchive
     /\ d \in MembersSeen(s.log) => ~ShowsCurrent(s)
     /\ Cardinality(granted) < MaxApprovals
     /\ \E extra \in absorbed :
          Set(d, IF Rule("leave-old-log")
                 THEN [StartedLog(genesis, kept \o extra) EXCEPT
                         !.saved = s.saved, !.archive = ArchiveOf(s), !.own = OwnVersions(s),
                         !.pending = IF Rule("leave-out-agents") \/ AgentsIn(s.log) = {} THEN @
                                     ELSE [NextOp(<<genesis>>, "agent_set", d, AgentsIn(s.log))
                                             EXCEPT !.approval = genesis.approval]]
                 ELSE [s EXCEPT !.status = "ok", !.kept = {}, !.unknownDropped = FALSE])
     /\ sent' = IF Rule("leave-old-log") THEN sent \union {genesis} ELSE sent
     /\ granted' = IF asked THEN granted \union {a} ELSE granted
     /\ UNCHANGED <<server, commits, backup>>

\* The user of d picks one version from the archive that the new log lacks.  The versions that
\* it is based on come with it, parents first.
AddFromArchive(d) ==
  LET s == dev[d]
      all == ArchivedVersions(s.archive)
      here == {o.change.id : o \in Range(s.log)} \union {v.id : v \in Range(OutboxVersions(s))}
      missing == {v \in Range(all) : v.id \notin here}
      parentsIn(set) == set \union {v \in missing : \E w \in set : v.id \in w.parents}
  IN /\ IsLive(d)
     /\ \E v \in missing :
          \* No graph in these runs is deeper than three versions.
          LET picked == parentsIn(parentsIn({v}))
          IN Set(d, [s EXCEPT
               !.outbox = @ \o Unsent(SelectSeq(all, LAMBDA w : w \in picked)),
               !.chosen = @ \union {w.id : w \in picked}])
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* The server says that the evidence is void, for example because the log was replaced or
\* reset.  A correct client ignores this, so it is a step only without that rule.
ClaimWarningOver(d) ==
  /\ ~Rule("ignore-server-claims") /\ IsLive(d)
  /\ dev[d].status = "ok" => HasWarning(dev[d])
  /\ Set(d, [dev[d] EXCEPT !.status = "ok", !.kept = {}, !.unknownDropped = FALSE])
  /\ UNCHANGED <<sent, server, commits, granted, backup>>

----------------------------------------------------------------------------
(* The honest server *)

\* A request arrives, perhaps late or for the second time.  Only the atomic
\* swap on the expected head decides whether it commits.
Commit(o) ==
  /\ o \in sent /\ o \notin commits
  \* With this rule removed, the head was right when the server checked it, and
  \* the write does not compare it again.
  /\ IF Rule("compare-and-swap") THEN o.prev = server ELSE o.prev \in commits
  /\ PassesValidity(LogOf(o.prev), o)
  /\ server' = o
  /\ commits' = commits \union {o}
  /\ UNCHANGED <<dev, sent, granted, backup>>

CommitSome == Server = "honest" /\ \E o \in sent : Commit(o)

\* The server answers a fetch with a snapshot of its head.  A fetch that finds
\* nothing new changes nothing, so it is not a step.
Fetch(d) ==
  LET s == dev[d]
  IN /\ Server = "honest" /\ IsSyncing(d) /\ d \in Members(LogOf(server))
     /\ server # Last(s.log)
     /\ IF Rule("discard-late-replies") THEN s.replies = {}
        ELSE Cardinality(s.replies) < 2 /\ server \notin s.replies
     /\ Set(d, [s EXCEPT !.replies = @ \union {server}])
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

\* The statements by e that the server accepted.  The holder of a copied key can
\* sign a statement about any operation, also after the revocation.
Accepted(e) ==
  Statements(e) \union
    IF e \notin Compromised THEN {}
    ELSE IF Rule("server-checks-statements") THEN sent \intersect Range(LogOf(server)) ELSE sent

\* The client takes one operation from the reply with head h, or finds the end.
\* Every statement that the server accepted for a head up to h arrives with it, also
\* from revoked devices.  That is more than the protocol lets an honest server send.
\* The quantifiers over one value make TLC compute it only once.
Process(d, h) ==
  LET s == dev[d]
      n == Len(s.log)
  IN /\ IsSyncing(d) /\ h \in s.replies
     /\ \E next \in {IF h.seq < n THEN Frozen(s, {})
                     ELSE IF h.seq = n THEN (IF h = Last(s.log) THEN s ELSE Frozen(s, {h}))
                     ELSE Received(d, s, LogOf(h)[n + 1])} :
        \E arrived \in {UNION {{Entry(e, o, TRUE) : o \in {p \in Accepted(e) : p.seq <= h.seq}} :
                                 e \in Devices \ {d}}} :
          \E after \in {IF next.status = "frozen" THEN next ELSE ReceivedStatements(next, arrived)} :
            Set(d, IF Len(after.log) >= h.seq THEN [after EXCEPT !.replies = @ \ {h}] ELSE after)
     /\ UNCHANGED <<sent, server, commits, granted, backup>>

ProcessSome(d) == \E h \in dev[d].replies : Process(d, h)

\* The reply is lost, or the client stops waiting for it.
GiveUp(d) ==
  /\ Rule("discard-late-replies") /\ dev[d].replies # {}
  /\ Set(d, [dev[d] EXCEPT !.replies = {}])
  /\ UNCHANGED <<sent, server, commits, granted, backup>>

HonestServer ==
  \/ CommitSome
  \/ \E d \in Devices : Fetch(d) \/ ProcessSome(d) \/ GiveUp(d)

----------------------------------------------------------------------------

Init ==
  /\ dev = [d \in Devices |->
              IF d \in Founders
              THEN [NewDevice EXCEPT !.life = IF d \in Stolen THEN "lost" ELSE "live",
                                     !.log = <<Base>>,
                                     !.view = MergeVersion(EmptyView, BaseVersion)]
              ELSE NewDevice]
  /\ sent = {}
  /\ server = Base
  /\ commits = {Base}
  /\ granted = {}
  /\ backup = NoBackup

Next ==
  \/ \E d \in Editors : EditSome(d)
  \/ \E d \in Approvers : ApproveSome(d) \/ Rotate(d)
  \/ \E d \in Devices :
       \/ SendChange(d) \/ SendBatch(d) \/ SignAgain(d)
       \/ Cancel(d) \/ Crash(d) \/ Lose(d) \/ WriteBackup(d)
  \/ \E x, a \in Devices : Join(x, a)
  \/ \E r \in Restorers : Restore(r)
  \/ ForgeSome
  \/ HostileServer
  \/ HonestServer
  \/ \E d \in Targets : InventStatement(d)
  \/ \E d \in Comparers : CompareSome(d) \/ ReadReply(d) \/ Dismiss(d)
  \/ \E d \in Starters : StartNewLog(d) \/ ClaimWarningOver(d)
  \/ Starters # {} /\ \E d \in Devices : AddFromArchive(d)

Spec == Init /\ [][Next]_vars

\* A device that can act acts, and a request or a reply that is repeated often
\* enough arrives.  Users, crashes, and lost replies have no fairness.
Fairness ==
  /\ WF_vars(CommitSome)
  /\ \A d \in Devices :
       /\ WF_vars(SendChange(d))
       /\ WF_vars(SendBatch(d))
       /\ WF_vars(SignAgain(d))
       /\ WF_vars(Fetch(d))
       /\ SF_vars(ProcessSome(d))

FairSpec == Spec /\ Fairness

----------------------------------------------------------------------------
(* Safety.  None of these uses a client-side check, so a removed rule      *)
(* cannot also weaken the property that should notice it.                  *)

LiveDevices == {d \in Devices : IsLive(d)}
JoinedDevices == {d \in Devices : dev[d].life # "out"}

Diverged(l, m) == \E i \in 1..Min(Len(l), Len(m)) : l[i] # m[i]

TypeOK ==
  /\ \A o \in sent :
       /\ o.seq = Len(LogOf(o))
       /\ o.kind = "genesis" <=> o.prev = NoOp
  /\ \A d \in Devices :
       LET s == dev[d]
       IN /\ s.life \in {"out", "live", "lost"}
          /\ s.status \in {"ok", "frozen"}
          /\ s.life = "out" <=> s.log = <<>>
          /\ s.pending = NoOp \/ s.pending.author = d
          /\ s.approval = NoApproval \/ s.approval \in granted
          /\ s.notices \subseteq Range(s.log)
          /\ Rule("discard-late-replies") => Cardinality(s.replies) <= 1

\* INV-1.  A device leaves a log only when it moves all of it to its archive, which then
\* never changes.
NoAcceptedRollback ==
  [][\A d \in JoinedDevices :
       \/ IsPrefix(dev[d].log, dev'[d].log) /\ dev'[d].archive = dev[d].archive
       \/ dev[d].archive = NoArchive /\ dev'[d].archive.log = dev[d].log]_vars

\* Commitment h is to the branch of another device, and the log of d has another
\* operation there.
IsForkEvidence(d, h) ==
  LET l == dev[d].log
      o == h.op
  IN /\ h.signed /\ o.vault = l[1].vault
     /\ o.seq <= Len(l) /\ l[o.seq] # o
     /\ \E e \in Devices : \E m \in LogsOf(e) : o.seq <= Len(m) /\ m[o.seq] = o

\* INV-2, first part.  It covers every operation, and every statement of a device
\* that the log of d has added by now, if d had room for the statement.
ForkDetected ==
  \A d \in LiveDevices : \A h \in dev[d].heard :
    (IsForkEvidence(d, h) /\ h.room /\ IsKnown(dev[d].log, h.from))
      => dev[d].status = "frozen"

\* INV-2, second part, without its exception for a fork with a revoked device.  It holds in
\* every run in which the log of the comparing device revokes nobody.
NoCurrentOnFork ==
  \A d \in LiveDevices : \A h \in dev[d].heard :
    IsForkEvidence(d, h) => ~ShowsCurrent(dev[d])

\* INV-18, and the exception in the second part of INV-2.  If a dismissal hides a fork, d had
\* received every sign of it before, and its log had revoked a device that signed one of the
\* missing operations.
DismissalHidesOnlyRevoked ==
  \A d \in LiveDevices : ShowsCurrent(dev[d]) =>
    \A h \in dev[d].heard : IsForkEvidence(d, h) =>
      \E c \in dev[d].dismissals : h.op \in c.byRevoked

\* A member that is lost from the start never matches.  It blocks every dismissal until the
\* log revokes it.
LostMemberBlocksDismissal ==
  \A d \in LiveDevices : (ShowsCurrent(dev[d]) /\ dev[d].dismissals # {}) =>
    Stolen \subseteq Revoked(dev[d].log)

\* INV-2 before the exceptions for unknown signers and for a lack of room.
ForkDetectedOldWording ==
  \A d \in LiveDevices : \A h \in dev[d].heard :
    IsForkEvidence(d, h) => dev[d].status = "frozen"

\* INV-3.  o.prev commits to the log that the author had verified when it signed
\* o.  Logs only grow, so if the logs of the author and of d had diverged by
\* then, that log also contradicts the log of d now.
ForksNeverJoin ==
  \A d \in JoinedDevices : \A i \in DOMAIN dev[d].log :
    ~Diverged(LogOf(dev[d].log[i].prev), dev[d].log)

\* INV-4
Convergence ==
  \A d, e \in LiveDevices :
    LET s == dev[d]
        t == dev[e]
    IN (/\ s.log = t.log /\ s.outbox = <<>> /\ t.outbox = <<>>
        /\ {d, e} \subseteq Members(s.log))
       => /\ s.view.current = t.view.current
          /\ \A i \in ItemsIn(s.view.current) :
               Shown(s.view.current, i) = Shown(t.view.current, i)
          /\ MembersSeen(s.log) = MembersSeen(t.log)

\* INV-6
NoSilentLoss ==
  \A d \in LiveDevices :
    LET l == dev[d].log
    IN \A i \in DOMAIN l : IsReadable(l[i]) =>
         \/ l[i].change \in dev[d].view.current
         \/ \E j \in (i + 1)..Len(l) :
              l[j].change.item = l[i].change.item /\ l[i].change.id \in l[j].change.parents

\* INV-8
AuthenticOperations ==
  \A d \in JoinedDevices : \A i \in 2..Len(dev[d].log) :
    dev[d].log[i].author \in Members(SubSeq(dev[d].log, 1, i - 1))

\* INV-9
RevocationIsFinal ==
  \A d \in JoinedDevices :
    LET l == dev[d].log
    IN \A i \in DOMAIN l : l[i].kind = "epoch_change" =>
         \A j \in (i + 1)..Len(l) : l[j].author \notin l[i].target

\* INV-10.  A device that was ever a member at epoch k has every key up to k.
NewDataUsesNewKey ==
  \A d \in JoinedDevices :
    LET l == dev[d].log
    IN \A i \in DOMAIN l : l[i].kind = "epoch_change" =>
         \A j \in (i + 1)..Len(l) : IsReadable(l[j]) =>
           \A x \in l[i].target : \A p \in 1..(i - 1) :
             x \in Members(SubSeq(l, 1, p)) => l[j].enc > l[p].epoch

\* INV-11, and stronger: the log itself never holds one change_id twice.
NoDoubledChange ==
  \A d \in JoinedDevices :
    LET s == dev[d]
    IN /\ \A i, j \in DOMAIN s.view.applied :
            s.view.applied[i] = s.view.applied[j] => i = j
       /\ \A i, j \in DOMAIN s.log :
            IsReadable(s.log[i]) /\ s.log[i].change.id = s.log[j].change.id => i = j

\* INV-12, for an honest server
OneWinner ==
  /\ \A a, b \in commits : a.prev = b.prev => a = b
  /\ \A o \in commits : o \in Range(LogOf(server))
  /\ \A d \in JoinedDevices : IsPrefix(dev[d].log, LogOf(server))

\* INV-13, for an honest server
NoFalseAlarm == \A d \in Devices : dev[d].status # "frozen"

ActiveIds(s) == {v.id : v \in Range(OutboxVersions(s))} \union {o.change.id : o \in Range(s.log)}
ArchivedIds(s) == {v.id : v \in Range(ArchivedVersions(s.archive))}
StoredIds(s) == ActiveIds(s) \union ArchivedIds(s)

\* INV-14, also for a revoked device.
OutboxSafety ==
  \A d \in LiveDevices : \A c \in dev[d].saved :
    \/ c.id \in StoredIds(dev[d])
    \/ c.body = "oversized" /\ \E later \in dev[d].saved : c.id \in later.edited

\* INV-14 before the exception for a change that is too large.
OutboxSafetyOldWording ==
  \A d \in LiveDevices : \A c \in dev[d].saved : c.id \in StoredIds(dev[d])

\* INV-15
NoUnannouncedDeviceChange ==
  \A d \in LiveDevices :
    LET s == dev[d]
    IN \A i \in (JoinedAt(d) + 1)..Len(s.log) :
         (IsDeviceChange(s.log[i]) /\ (s.log[i].author # d \/ s.log[i].forged))
           => s.log[i] \in s.notices

\* INV-16.  A restore needs both secrets instead of an approval.
ApprovedChangesOnly ==
  /\ \A o \in sent \union {dev[d].pending : d \in Devices} :
       (/\ o # NoOp /\ ~o.forged
        /\ IsDeviceChange(o) \/ (o.kind = "genesis" /\ o.author \notin Restorers)) =>
         \E a \in granted :
           /\ a.id = o.approval /\ a.by = o.author
           /\ a.kind = o.kind /\ a.target = o.target
           /\ o.kind = "epoch_change" => a.remaining = Members(LogOf(o))
  /\ \A d \in JoinedDevices : \A i, j \in DOMAIN dev[d].log :
       (dev[d].log[i].approval # NoId /\ dev[d].log[i].approval = dev[d].log[j].approval)
         => i = j

\* INV-17
RecoveryStartsApart ==
  \A r \in Restorers \intersect JoinedDevices : \A d \in JoinedDevices :
    r \in Added(dev[d].log) \/ d = r =>
      /\ \A o \in Range(dev[d].log) : o.vault # FirstVault
      /\ Members(dev[d].log) \intersect Founders = {}

\* INV-17 for a log that replaced another one.
NewLogStartsApart ==
  \A d \in JoinedDevices : dev[d].archive # NoArchive =>
    /\ \A o \in Range(dev[d].log) : o.vault # dev[d].archive.log[1].vault
    /\ AgentsIn(dev[d].log) \intersect AgentsIn(dev[d].archive.log) = {}

\* INV-19.  Every version in a new log was in the old log or the outbox of the device that
\* started it, was saved in the new log, or was chosen by the user of the device that sent it.
NewLogAbsorbsNothing ==
  \A d \in JoinedDevices :
  \A o \in {p \in Range(dev[d].log) : p.vault \in Starters /\ IsReadable(p)} :
    \/ o.change \in dev[o.vault].own
    \/ \E e \in Devices : \E c \in dev[e].saved : c.id = o.change.id /\ c.vault = o.vault
    \/ o.change.id \in dev[o.author].chosen

\* INV-20.  A device that leaves its log archives every version unchanged.  The device that
\* starts the new log also takes every version unchanged into it.
NewLogKeepsLocalState ==
  \A d \in LiveDevices :
    LET s == dev[d]
    IN /\ s.own \subseteq Range(ArchivedVersions(s.archive))
       /\ (s.own # {} /\ s.log[1].author = d) => s.own \subseteq OwnVersions(s)

----------------------------------------------------------------------------
(* Liveness, for an honest server.  The bounds end the edits. *)

SyncedExcept(allowed) ==
  \A d \in Devices :
    (IsLive(d) /\ d \in Members(LogOf(server))) =>
      /\ dev[d].log = LogOf(server)
      /\ \A v \in Range(OutboxVersions(dev[d])) : v.body \in allowed
      /\ dev[d].pending = NoOp
      /\ ShowsCurrent(dev[d])

\* A change that is too large stays in the outbox until the user edits the item.
EventuallySynced == <>[]SyncedExcept({"oversized"})

\* The liveness property before the exception for a change that is too large.
EventuallySyncedOldWording == <>[]SyncedExcept({})

----------------------------------------------------------------------------
(* Limits that the specification accepts.  Each statement below is false,  *)
(* and a run must find the state that breaks it.                           *)

IsCurrent(d) == IsLive(d) /\ ShowsCurrent(dev[d])

\* HS-04: two clients on different branches are both Current.
NoHiddenFork ==
  \A d, e \in Devices :
    ~(IsCurrent(d) /\ IsCurrent(e) /\ Diverged(dev[d].log, dev[e].log))

\* HS-19: a client is Current and has no notice of a revocation that another
\* device verified, and it accepted a later operation of the revoked device.
NoHiddenDeviceChange ==
  \A d, e \in Devices :
    IsCurrent(d) /\ IsCurrent(e) =>
      \A o \in Range(dev[e].log) \ Range(dev[d].log) :
        IsDeviceChange(o) => \A p \in Range(dev[d].log) \ Range(dev[e].log) :
          p.author \notin o.target \/ o \in dev[d].notices

\* A device that is the only member left cannot dismiss anything.
DismissalNeedsMember ==
  [][\A d \in Devices : dev'[d].dismissals # dev[d].dismissals
       => Members(dev[d].log) \ {d} # {}]_vars

\* HS-35 needs no statement of its own.  A comparison with every member says nothing about a
\* revoked device, so NoCurrentOnFork is false in DismissRevoked.

\* A dismissal is possible: a client is Current again after one.
NoDismissal == \A d \in Devices : IsCurrent(d) => dev[d].dismissals = {}

\* The same after the client dropped a statement for a lack of room.
NoDismissalOfDrop ==
  \A d \in Devices : IsCurrent(d) => \A c \in dev[d].dismissals : ~c.dropped

\* A new log ends the frozen state: a client is Current in a new log, and the log in its
\* archive had forked with the log of another device.
NoNewLogAfterFork ==
  \A d, e \in Devices : \A m \in LogsOf(e) :
    LET old == dev[d].archive.log
    IN ~(IsCurrent(d) /\ old # <<>> /\ m[1] = old[1] /\ Diverged(old, m))

\* The same for a device that was the only member left, and that then enrolled another one.
NoNewLogAlone ==
  \A d \in Devices :
    ~(/\ IsCurrent(d) /\ dev[d].archive # NoArchive /\ Members(dev[d].archive.log) = {d}
      /\ \E e \in Devices \ {d} : IsCurrent(e) /\ dev[e].log = dev[d].log)

\* The same for a device that its own log had revoked.
NoNewLogAfterRevocation ==
  \A d \in Devices : ~(IsCurrent(d) /\ d \in Revoked(dev[d].archive.log))

\* A user can create an agent again in the new log.
NoAgentInNewLog ==
  \A d \in Devices : AgentsIn(dev[d].log) = {} \/ AgentsIn(dev[d].archive.log) = {}

\* A device that enrolled again adds a version from its archive, and it enters the new log.
NoAddedVersion ==
  \A d \in Devices : \A o \in Range(dev[d].log) : o.change.id \notin dev[o.author].chosen

=============================================================================
