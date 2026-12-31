----------------------------- MODULE AgentAudit -----------------------------
(***************************************************************************)
(* The use log of docs/specs/agent-access.md: records that agents sign, a  *)
(* server that stores them and can lie, and devices that check the server  *)
(* against checkpoints in the operation log.                               *)
(*                                                                         *)
(* A record is <<chain, n, by>>.  `by` is 0 for the honest client and 1    *)
(* for a thief with the token, who can sign any chain and number.  Nobody  *)
(* can change a record.  A checkpoint holds the list that it covers        *)
(* instead of the hash of that list.                                       *)
(***************************************************************************)
EXTENDS Merge

CONSTANTS
  Chains,     \* Installations of the command-line client.  Each has one chain.
  Devices,    \* Devices that read the use log
  MaxRecords, \* Bound on the records of all chains together
  MaxFalse,   \* Bound on the records that a thief signs
  Crashes     \* Whether writing a record and releasing a secret are separate steps

VARIABLES
  chain,     \* For each chain, the number of its last durable record
  step,      \* "idle", "written" but not flushed, or "flushed"
  released,  \* Ghost: for each chain, how often a secret left the client
  false,     \* The records that a thief signed
  view,      \* For each device, the list that it has accepted
  alarm,     \* For each device, whether it ever saw a list that contradicts it
  points,    \* The checkpoints in the operation log
  seen       \* For each device, how many checkpoints it has verified

vars == <<chain, step, released, false, view, alarm, points, seen>>

IsPrefix(s, t) == Len(s) <= Len(t) /\ \A i \in 1..Len(s) : s[i] = t[i]
Agrees(s, t) == IsPrefix(s, t) \/ IsPrefix(t, s)

RECURSIVE Sum(_)
Sum(S) ==
  IF S = {} THEN 0 ELSE LET c == CHOOSE x \in S : TRUE IN chain[c] + Sum(S \ {c})

----------------------------------------------------------------------------
(* The command-line client *)

\* A record that is written but not flushed disappears in a crash.
Write(c) ==
  /\ Crashes /\ step[c] = "idle"
  /\ step' = [step EXCEPT ![c] = "written"]
  /\ UNCHANGED <<chain, released, false, view, alarm, points, seen>>

Flush(c) ==
  /\ step[c] = "written" /\ Sum(Chains) < MaxRecords
  /\ chain' = [chain EXCEPT ![c] = @ + 1]
  /\ step' = [step EXCEPT ![c] = "flushed"]
  /\ UNCHANGED <<released, false, view, alarm, points, seen>>

Release(c) ==
  /\ step[c] = "flushed" \/ (~Rule("record-before-release") /\ step[c] = "written")
  /\ released[c] < MaxRecords
  /\ released' = [released EXCEPT ![c] = @ + 1]
  /\ step' = [step EXCEPT ![c] = "idle"]
  /\ UNCHANGED <<chain, false, view, alarm, points, seen>>

\* A flushed record without a release says too much, which is harmless.
Crash(c) ==
  /\ step[c] # "idle"
  /\ step' = [step EXCEPT ![c] = "idle"]
  /\ UNCHANGED <<chain, released, false, view, alarm, points, seen>>

\* The three steps at once, for the runs about the devices.
Use(c) ==
  /\ ~Crashes /\ Sum(Chains) < MaxRecords
  /\ chain' = [chain EXCEPT ![c] = @ + 1]
  /\ UNCHANGED <<step, released, false, view, alarm, points, seen>>

SignFalse(c, n) ==
  /\ Cardinality(false) < MaxFalse
  /\ false' = false \union {<<c, n, 1>>}
  /\ false' # false
  /\ UNCHANGED <<chain, step, released, view, alarm, points, seen>>

----------------------------------------------------------------------------
(* The devices.  The server offers any list of durable records.  A record  *)
(* that it leaves out may be late, lost, or hidden.  A device cannot tell. *)

Honest == UNION {{<<c, n, 0>> : n \in 1..chain[c]} : c \in Chains}
Durable == Honest \union false

Lists == UNION {{l \in [1..n -> Durable] : \A i, j \in 1..n : l[i] = l[j] => i = j}
                : n \in 0..Cardinality(Durable)}

KnownPoints(d) == {points[i] : i \in 1..seen[d]}

Contradicts(d, l) ==
  \/ Rule("extend-own-list") /\ ~IsPrefix(view[d], l)
  \/ Rule("compare-with-checkpoints") /\ \E p \in KnownPoints(d) : ~Agrees(p, l)

Offer(d, l) ==
  /\ l # view[d]
  /\ IF Contradicts(d, l)
     THEN alarm' = [alarm EXCEPT ![d] = TRUE] /\ UNCHANGED view
     ELSE view' = [view EXCEPT ![d] = l] /\ UNCHANGED alarm
  /\ UNCHANGED <<chain, step, released, false, points, seen>>

\* The next checkpoint arrives with the operation log.
SeePoint(d) ==
  /\ seen[d] < Len(points)
  /\ seen' = [seen EXCEPT ![d] = @ + 1]
  /\ alarm' = [alarm EXCEPT ![d] =
       @ \/ (Rule("compare-with-checkpoints") /\ ~Agrees(points[seen[d] + 1], view[d]))]
  /\ UNCHANGED <<chain, step, released, false, view, points>>

\* A record names the hash of the one before it.  An honest record therefore
\* needs the honest one before it.  A thief can name whatever fits.
HasGap(l) ==
  \E r \in Range(l) : r[2] > 1 /\
    ~\E q \in Range(l) :
       /\ q[1] = r[1] /\ q[2] = r[2] - 1
       /\ Rule("check-previous-hash") => (r[3] = 1 \/ q[3] = 0)

\* Two different records at one place of a chain: a copied client or a thief.
HasCopy(l) == \E q, r \in Range(l) : q # r /\ q[1] = r[1] /\ q[2] = r[2]

\* What the app tells the person about the use log.
ShowsComplete(d) ==
  /\ ~alarm[d]
  /\ Rule("compare-with-checkpoints") => \A p \in KnownPoints(d) : Len(p) <= Len(view[d])
  /\ Rule("show-gaps") => ~HasGap(view[d])
  /\ Rule("show-copies") => ~HasCopy(view[d])

Checkpoint(d) ==
  /\ seen[d] = Len(points)
  /\ Len(points) < 2
  /\ ~alarm[d]
  /\ \A p \in KnownPoints(d) : Len(view[d]) > Len(p)
  /\ view[d] # <<>>
  /\ points' = Append(points, view[d])
  /\ seen' = [seen EXCEPT ![d] = @ + 1]
  /\ UNCHANGED <<chain, step, released, false, view, alarm>>

----------------------------------------------------------------------------

Init ==
  /\ chain = [c \in Chains |-> 0]
  /\ step = [c \in Chains |-> "idle"]
  /\ released = [c \in Chains |-> 0]
  /\ false = {}
  /\ view = [d \in Devices |-> <<>>]
  /\ alarm = [d \in Devices |-> FALSE]
  /\ points = <<>>
  /\ seen = [d \in Devices |-> 0]

Next ==
  \/ \E c \in Chains :
       \/ Write(c) \/ Flush(c) \/ Release(c) \/ Crash(c) \/ Use(c)
       \/ \E n \in 1..MaxRecords : SignFalse(c, n)
  \/ \E d \in Devices :
       SeePoint(d) \/ Checkpoint(d) \/ \E l \in Lists : Offer(d, l)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
(* Properties *)

TypeOK ==
  /\ Sum(Chains) <= MaxRecords
  /\ \A d \in Devices : Range(view[d]) \subseteq Durable /\ seen[d] <= Len(points)

\* AG-INV-8.  An honest client releases a secret only after a durable record.
ReleaseIsRecorded == \A c \in Chains : released[c] <= chain[c]

\* AG-INV-9.  A record that a checkpoint covers cannot disappear unnoticed from
\* any device that has verified the checkpoint.
CheckpointedRecordsStay ==
  \A d \in Devices : ShowsComplete(d) =>
    \A p \in KnownPoints(d) : Range(p) \subseteq Range(view[d])

\* AG-INV-10.  If an honest record arrived, the ones before it are there, or the
\* device shows a problem.  A thief with the token cannot cover for the server.
MissingRecordsShow ==
  \A d \in Devices : ShowsComplete(d) =>
    \A r \in Range(view[d]) : r[3] = 0 =>
      \A n \in 1..r[2] : <<r[1], n, 0>> \in Range(view[d])

\* AG-INV-12.  A complete log never holds two records at one place of a chain.
CopiesShow ==
  \A d \in Devices : ShowsComplete(d) =>
    \A c \in Chains, n \in 1..MaxRecords :
      ~(<<c, n, 0>> \in Range(view[d]) /\ <<c, n, 1>> \in Range(view[d]))

\* AG-INV-11.  The list of a device only grows.
UseLogOnlyGrows == [][\A d \in Devices : IsPrefix(view[d], view'[d])]_vars

----------------------------------------------------------------------------
(* States that a run must reach. *)

\* The accepted limit: the server hides the newest records of a chain, and no
\* device notices.
NoHiddenTail ==
  \A d \in Devices : (ShowsComplete(d) /\ seen[d] > 0) => Honest \subseteq Range(view[d])

\* A device shows a complete log with a checkpoint and every use in it.
NoCompleteLog ==
  ~\E d \in Devices :
     /\ ShowsComplete(d) /\ seen[d] > 0 /\ Sum(Chains) = MaxRecords
     /\ Honest = Range(view[d])

=============================================================================
